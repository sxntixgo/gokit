package feedback

import (
	"bytes"
	"encoding/json"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// todo is a stand-in for the todo app's POST /api/v1/feedback: it keeps what it was sent.
type todo struct {
	mu     sync.Mutex
	status int
	got    []received
}

type received struct {
	auth   string
	fields map[string]string
	files  map[string][]byte
}

func (f *todo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rec := received{auth: r.Header.Get("Authorization"), fields: map[string]string{}, files: map[string][]byte{}}
	for k, v := range r.MultipartForm.Value {
		rec.fields[k] = v[0]
	}
	for _, fh := range r.MultipartForm.File["pictures"] {
		file, _ := fh.Open()
		rec.files[fh.Filename], _ = io.ReadAll(file)
		file.Close()
	}
	f.mu.Lock()
	f.got = append(f.got, rec)
	status := f.status
	f.mu.Unlock()
	if status == 0 {
		status = http.StatusCreated
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"id":"x"}`))
}

func pic(t *testing.T, format string) []byte {
	t.Helper()
	img := image.NewGray(image.Rect(0, 0, 3, 2))
	var buf bytes.Buffer
	var err error
	if format == "png" {
		err = png.Encode(&buf, img)
	} else {
		err = jpeg.Encode(&buf, img, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type file struct {
	name string
	data []byte
}

func form(t *testing.T, fields map[string]string, files ...file) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	for _, f := range files {
		part, _ := mw.CreateFormFile("pictures", f.name)
		_, _ = part.Write(f.data)
	}
	_ = mw.Close()
	return &body, mw.FormDataContentType()
}

func signedIn(r *http.Request) (string, bool) {
	who := r.Header.Get("X-Test-User")
	return who, who != ""
}

func setup(t *testing.T, mod func(*Config)) (*todo, http.Handler) {
	t.Helper()
	fake := &todo{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	cfg := Config{URL: srv.URL + "/api/v1/feedback", Key: "todo_pat_test", App: "books", Version: "1.2.3", Who: signedIn}
	if mod != nil {
		mod(&cfg)
	}
	return fake, Handler(cfg)
}

func do(h http.Handler, method, user string, body io.Reader, contentType string, header ...string) (int, map[string]any) {
	req := httptest.NewRequest(method, "/api/feedback", body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if user != "" {
		req.Header.Set("X-Test-User", user)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestSendsFeedbackToTodo(t *testing.T) {
	fake, h := setup(t, nil)
	png1, jpg1 := pic(t, "png"), pic(t, "jpeg")
	body, ct := form(t, map[string]string{"message": "  The cover is blank\nafter a reload  ", "page": "/shelves/3"},
		file{"shot.png", png1}, file{"photo.jpg", jpg1})
	status, out := do(h, http.MethodPost, "Ada <ada@example.com>", body, ct, "User-Agent", "Firefox 140") // sensitive-ok: test fixture
	if status != http.StatusCreated || out["ok"] != true {
		t.Fatalf("%d %v", status, out)
	}
	if len(fake.got) != 1 {
		t.Fatalf("todo got %d requests", len(fake.got))
	}
	got := fake.got[0]
	if got.auth != "Bearer todo_pat_test" {
		t.Errorf("auth %q", got.auth)
	}
	want := map[string]string{"app": "books", "version": "1.2.3", "sender": "Ada <ada@example.com>", // sensitive-ok: test fixture
		"message": "The cover is blank\nafter a reload", "page": "/shelves/3", "browser": "Firefox 140"}
	for k, v := range want {
		if got.fields[k] != v {
			t.Errorf("%s = %q, want %q", k, got.fields[k], v)
		}
	}
	if !bytes.Equal(got.files["shot.png"], png1) || !bytes.Equal(got.files["photo.jpg"], jpg1) {
		t.Errorf("pictures: %d files", len(got.files))
	}

	// Empty optional fields are left out; a long page and browser are cut.
	body, ct = form(t, map[string]string{"message": "x", "page": strings.Repeat("p", 600)})
	if status, _ := do(h, http.MethodPost, "Ada", body, ct, "User-Agent", strings.Repeat("u", 400)); status != http.StatusCreated {
		t.Fatal(status)
	}
	got = fake.got[1]
	if len(got.fields["page"]) != 500 || len(got.fields["browser"]) != 300 {
		t.Errorf("page %d browser %d", len(got.fields["page"]), len(got.fields["browser"]))
	}
}

func TestVersionLeftOutWhenEmpty(t *testing.T) {
	fake, h := setup(t, func(c *Config) { c.Version = "" })
	body, ct := form(t, map[string]string{"message": "x"})
	do(h, http.MethodPost, "Ada", body, ct)
	if _, ok := fake.got[0].fields["version"]; ok {
		t.Errorf("an empty version was sent: %v", fake.got[0].fields)
	}
	if _, ok := fake.got[0].fields["page"]; ok {
		t.Errorf("an empty page was sent: %v", fake.got[0].fields)
	}
}

func TestEnabledAndMethods(t *testing.T) {
	_, h := setup(t, nil)
	if status, out := do(h, http.MethodGet, "", nil, ""); status != 200 || out["enabled"] != true {
		t.Errorf("GET: %d %v", status, out)
	}
	if status, _ := do(h, http.MethodPut, "Ada", nil, ""); status != http.StatusMethodNotAllowed {
		t.Errorf("PUT: %d", status)
	}
	for _, mod := range []func(*Config){
		func(c *Config) { c.URL = "" }, func(c *Config) { c.Key = "" },
		func(c *Config) { c.App = "" }, func(c *Config) { c.Who = nil },
	} {
		_, off := setup(t, mod)
		if status, out := do(off, http.MethodGet, "", nil, ""); status != 200 || out["enabled"] != false {
			t.Errorf("GET when not set up: %d %v", status, out)
		}
		body, ct := form(t, map[string]string{"message": "x"})
		if status, _ := do(off, http.MethodPost, "Ada", body, ct); status != http.StatusNotFound {
			t.Errorf("POST when not set up: %d", status)
		}
	}
}

func TestRefusals(t *testing.T) {
	fake, h := setup(t, nil)
	small := pic(t, "png")
	cases := []struct {
		name   string
		user   string
		fields map[string]string
		files  []file
		status int
		error  string
	}{
		{"not signed in", "", map[string]string{"message": "x"}, nil, 401, "Sign in to send feedback."},
		{"no message", "Ada", map[string]string{"message": " \n "}, nil, 400, "Write what you'd like to say."},
		{"long message", "Ada", map[string]string{"message": strings.Repeat("m", MaxMessage+1)}, nil, 400, "Keep it under 5000 characters."},
		{"four pictures", "Ada", map[string]string{"message": "x"}, []file{{"a.png", small}, {"b.png", small}, {"c.png", small}, {"d.png", small}}, 400, "Add at most 3 pictures."},
		{"a big picture", "Ada", map[string]string{"message": "x"}, []file{{"a.png", append(append([]byte{}, small...), make([]byte, MaxPictureBytes)...)}}, 400, "A picture may be at most 5 MB."},
		{"a gif", "Ada", map[string]string{"message": "x"}, []file{{"a.gif", []byte("GIF89a....")}}, 400, "Pictures must be PNG or JPEG."},
		{"too much", "Ada", map[string]string{"message": "x"}, []file{{"a.png", make([]byte, maxBody)}}, 413, "Send at most 3 pictures of 5 MB each."},
	}
	for _, tc := range cases {
		body, ct := form(t, tc.fields, tc.files...)
		status, out := do(h, http.MethodPost, tc.user, body, ct)
		if status != tc.status || out["error"] != tc.error {
			t.Errorf("%s: %d %v", tc.name, status, out)
		}
	}
	if status, out := do(h, http.MethodPost, "Ada", strings.NewReader(`{"message":"x"}`), "application/json"); status != 400 || out["error"] != "Send the feedback as a form." {
		t.Errorf("JSON: %d %v", status, out)
	}
	if len(fake.got) != 0 {
		t.Errorf("refused feedback reached todo: %d", len(fake.got))
	}
}

func TestTodoTroubleIs502(t *testing.T) {
	fake, h := setup(t, nil)
	fake.status = http.StatusForbidden // the key was revoked
	body, ct := form(t, map[string]string{"message": "x"})
	if status, out := do(h, http.MethodPost, "Ada", body, ct); status != http.StatusBadGateway ||
		out["error"] != "Feedback could not be sent right now. Try again later." {
		t.Errorf("revoked key: %d %v", status, out)
	}
	_, down := setup(t, func(c *Config) { c.URL = "http://127.0.0.1:1/api/v1/feedback" })
	body, ct = form(t, map[string]string{"message": "x"})
	if status, _ := do(down, http.MethodPost, "Ada", body, ct); status != http.StatusBadGateway {
		t.Errorf("todo down: %d", status)
	}
	_, bad := setup(t, func(c *Config) { c.URL = "http://bad host/" })
	body, ct = form(t, map[string]string{"message": "x"})
	if status, _ := do(bad, http.MethodPost, "Ada", body, ct); status != http.StatusBadGateway {
		t.Errorf("a bad URL: %d", status)
	}
}

func TestRateLimitPerPerson(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	_, h := setup(t, func(c *Config) { c.PerHour = 2; c.Now = func() time.Time { return now } })
	send := func(user string) int {
		body, ct := form(t, map[string]string{"message": "x"})
		status, _ := do(h, http.MethodPost, user, body, ct)
		return status
	}
	if send("Ada") != 201 || send("Ada") != 201 {
		t.Fatal("the first two")
	}
	if got := send("Ada"); got != http.StatusTooManyRequests {
		t.Errorf("third in the hour: %d", got)
	}
	if send("Bo") != 201 {
		t.Error("someone else is limited too")
	}
	now = now.Add(61 * time.Minute)
	if send("Ada") != 201 {
		t.Error("an hour later")
	}
}

// A picture whose temporary file is gone (multipart keeps large parts on disk) can't be sniffed
// or sent. The remaining uncovered line, an io.Copy failure while reading an open temp file, needs a
// failing disk.
func TestPictureFileGone(t *testing.T) {
	body, ct := form(t, map[string]string{"message": "x"}, file{"a.png", pic(t, "png")})
	req := httptest.NewRequest(http.MethodPost, "/api/feedback", body)
	req.Header.Set("Content-Type", ct)
	if err := req.ParseMultipartForm(0); err != nil { // 0: every file part goes to a temporary file
		t.Fatal(err)
	}
	f := req.MultipartForm
	if err := f.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	fh := f.File["pictures"][0]
	if got := sniff(fh); got != "" {
		t.Errorf("sniff of a removed file: %q", got)
	}
	fake, _ := setup(t, nil)
	srv := httptest.NewServer(fake)
	defer srv.Close()
	err := send(req, Config{URL: srv.URL, Key: "k", App: "books", Client: http.DefaultClient}, "Ada", f)
	if err == nil || !strings.Contains(err.Error(), "open picture") {
		t.Errorf("send with a removed picture: %v", err)
	}
	if len(fake.got) != 0 {
		t.Error("todo was called")
	}
}
