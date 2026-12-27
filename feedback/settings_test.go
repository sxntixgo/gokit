package feedback

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/audit"
)

// memStore is a Store in memory, with failures on demand.
type memStore struct {
	mu      sync.Mutex
	st      Settings
	found   bool
	loadErr error
	saveErr error
	saves   int
}

func (m *memStore) Load(context.Context) (Settings, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.st, m.found, m.loadErr
}

func (m *memStore) Save(_ context.Context, s Settings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.saveErr != nil {
		return m.saveErr
	}
	m.st, m.found = s, true
	m.saves++
	return nil
}

type sinkRec struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *sinkRec) Record(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

var fixed = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func manager(t *testing.T, store *memStore, env Settings, sink audit.Sink) *Manager {
	t.Helper()
	m, err := NewManager(context.Background(), ManagerConfig{Store: store, Env: env, Audit: sink, Now: func() time.Time { return fixed }})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func ptr[T any](v T) *T { return &v }

func TestNewManagerStartsFromWhatThereIs(t *testing.T) {
	if _, err := NewManager(context.Background(), ManagerConfig{}); err == nil {
		t.Fatal("a Manager without a Store started")
	}

	off := manager(t, &memStore{}, Settings{URL: " https://todo.example/api/v1/feedback "}, nil)
	if v := off.View(); v.Enabled || v.Source != SourceOff || v.URL != "https://todo.example/api/v1/feedback" || v.KeySet {
		t.Fatalf("env without a key: %+v", v)
	}

	env := manager(t, &memStore{}, Settings{URL: "https://todo.example/api/v1/feedback", Key: "k1", List: " Ideas ", Enabled: false}, nil)
	if v := env.View(); !v.Enabled || v.Source != SourceEnv || !v.KeySet || v.UpdatedAt != nil || v.List != "Ideas" {
		t.Fatalf("env with both: %+v", v)
	}

	stored := &memStore{found: true, st: Settings{URL: "https://a.example/api/v1/feedback", Key: "k2", UpdatedAt: fixed, UpdatedBy: "u1"}}
	app := manager(t, stored, Settings{URL: "https://env.example", Key: "env"}, nil)
	if v := app.View(); v.Enabled || v.Source != SourceApp || v.URL != "https://a.example/api/v1/feedback" || v.UpdatedAt == nil || v.UpdatedBy != "u1" {
		t.Fatalf("stored settings win over env, off stays off: %+v", v)
	}
	if app.Current().Key != "k2" {
		t.Fatal("the stored key is not the live one")
	}

	unreadable := &memStore{found: true, st: Settings{Enabled: true, URL: "https://a.example/x", Key: "garbled"}, loadErr: ErrKeyUnreadable}
	u := manager(t, unreadable, Settings{}, nil)
	if v := u.View(); !v.KeyUnreadable || v.KeySet || u.Current().usable() {
		t.Fatalf("an unreadable key must leave feedback unusable: %+v", v)
	}

	if _, err := NewManager(context.Background(), ManagerConfig{Store: &memStore{loadErr: errors.New("db down")}}); err == nil || !strings.Contains(err.Error(), "db down") {
		t.Fatalf("a failing Store: %v", err)
	}
}

func TestUpdateChecksSavesAndAudits(t *testing.T) {
	store, sink := &memStore{}, &sinkRec{}
	m := manager(t, store, Settings{}, sink)
	ctx := context.Background()

	for _, tc := range []struct {
		p    Patch
		want string
	}{
		{Patch{URL: ptr("todo.example/api")}, "full address"},
		{Patch{URL: ptr("ftp://todo.example/x")}, "full address"},
		{Patch{URL: ptr("https://user:pw@todo.example/x")}, "full address"},
		{Patch{URL: ptr("https://%zz")}, "full address"},
		{Patch{Key: ptr("two words")}, "API key"},
		{Patch{Key: ptr(strings.Repeat("k", 501))}, "API key"},
		{Patch{List: ptr(strings.Repeat("l", MaxListName+1))}, "list name"},
		{Patch{List: ptr("two\nlines")}, "list name"},
		{Patch{Enabled: ptr(true)}, "address"},
		{Patch{Enabled: ptr(true), URL: ptr("https://todo.example/api/v1/feedback")}, "API key"},
	} {
		_, err := m.Update(ctx, "admin", tc.p)
		var bad *ValidationError
		if !errors.As(err, &bad) || !strings.Contains(bad.Error(), tc.want) {
			t.Fatalf("%+v: %v, want a refusal about %q", tc.p, err, tc.want)
		}
	}
	if store.saves != 0 || len(sink.events) != 0 {
		t.Fatal("a refused save stored or audited something")
	}

	v, err := m.Update(ctx, "admin", Patch{Enabled: ptr(true), URL: ptr(" http://todo-backend-go:8000/api/v1/feedback "), Key: ptr(" todo_pat_1 "), List: ptr(" Bugs ")})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Enabled || !v.KeySet || v.Source != SourceApp || v.UpdatedBy != "admin" || !v.UpdatedAt.Equal(fixed) {
		t.Fatalf("after saving: %+v", v)
	}
	if store.st.Key != "todo_pat_1" || store.st.URL != "http://todo-backend-go:8000/api/v1/feedback" || store.st.List != "Bugs" || v.List != "Bugs" {
		t.Fatalf("stored: %+v", store.st)
	}
	if got := sink.events[0]; got.Type != "feedback.settings.changed" || got.UserID != "admin" || got.Detail["fields"] != "url,key,list,enabled" {
		t.Fatalf("audit: %+v", got)
	}
	if b, _ := json.Marshal(v); strings.Contains(string(b), "todo_pat_1") {
		t.Fatal("the View carries the key")
	}

	// Nothing changed: nothing saved.
	if _, err := m.Update(ctx, "admin", Patch{URL: ptr("http://todo-backend-go:8000/api/v1/feedback"), Key: ptr("todo_pat_1"), Enabled: ptr(true)}); err != nil || store.saves != 1 {
		t.Fatalf("a no-op saved: %v, %d saves", err, store.saves)
	}

	// Off is off, and the key may go once it is.
	if _, err := m.Update(ctx, "admin", Patch{Key: ptr("")}); err == nil {
		t.Fatal("removed the key while feedback is on")
	}
	if v, err := m.Update(ctx, "admin", Patch{Enabled: ptr(false), Key: ptr("")}); err != nil || v.Enabled || v.KeySet {
		t.Fatalf("turning off: %+v %v", v, err)
	}

	store.saveErr = errors.New("disk full")
	if _, err := m.Update(ctx, "admin", Patch{URL: ptr("https://elsewhere.example/x")}); err == nil || m.Current().URL == "https://elsewhere.example/x" {
		t.Fatal("a failed save changed the live settings")
	}
}

func TestUpdateKeepsTheEnvironmentsValuesInTheApp(t *testing.T) {
	store, sink := &memStore{}, &sinkRec{}
	m := manager(t, store, Settings{URL: "https://todo.example/api/v1/feedback", Key: "env-key"}, sink)
	v, err := m.Update(context.Background(), "admin", Patch{})
	if err != nil || v.Source != SourceApp || store.st.Key != "env-key" || sink.events[0].Detail["fields"] != "saved" {
		t.Fatalf("%+v %v %+v", v, err, sink.events)
	}
}

func TestEnteringTheKeyAgainClearsUnreadable(t *testing.T) {
	store := &memStore{found: true, st: Settings{URL: "https://a.example/x", Key: "old"}, loadErr: ErrKeyUnreadable}
	m := manager(t, store, Settings{}, nil)
	store.loadErr = nil
	v, err := m.Update(context.Background(), "admin", Patch{Key: ptr("new"), Enabled: ptr(true)})
	if err != nil || v.KeyUnreadable || !v.Enabled {
		t.Fatalf("%+v %v", v, err)
	}
}

func admin(r *http.Request) (string, bool) {
	id := r.Header.Get("X-Admin")
	return id, id != ""
}

func call(h http.Handler, method, who, body string) (int, map[string]any) {
	req := httptest.NewRequest(method, "/api/admin/feedback", strings.NewReader(body))
	if who != "" {
		req.Header.Set("X-Admin", who)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestAdminHandler(t *testing.T) {
	store := &memStore{}
	m := manager(t, store, Settings{}, nil)
	h := AdminHandler(m, admin)

	if code, _ := call(h, "GET", "", ""); code != http.StatusForbidden {
		t.Fatalf("not an admin: %d", code)
	}
	if code, out := call(h, "GET", "a1", ""); code != 200 || out["source"] != "off" || out["key_set"] != false {
		t.Fatalf("GET: %d %v", code, out)
	}
	if code, _ := call(h, "PUT", "a1", "{"); code != 400 {
		t.Fatalf("bad JSON: %d", code)
	}
	if code, _ := call(h, "PUT", "a1", `{"colour":"red"}`); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}
	if code, out := call(h, "PUT", "a1", `{"enabled":true}`); code != 400 || !strings.Contains(out["error"].(string), "address") {
		t.Fatalf("refused: %d %v", code, out)
	}
	code, out := call(h, "PATCH", "a1", `{"enabled":true,"url":"https://todo.example/api/v1/feedback","key":"k"}`)
	if code != 200 || out["enabled"] != true || out["key_set"] != true || out["key"] != nil {
		t.Fatalf("saved: %d %v", code, out)
	}
	store.saveErr = errors.New("db gone")
	if code, out := call(h, "PUT", "a1", `{"enabled":false}`); code != 500 || strings.Contains(out["error"].(string), "db gone") {
		t.Fatalf("store failure: %d %v", code, out)
	}
	if code, _ := call(h, "DELETE", "a1", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE: %d", code)
	}
}

func TestHandlerFollowsTheLiveSettings(t *testing.T) {
	fake := &todo{}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	store := &memStore{}
	m := manager(t, store, Settings{}, nil)
	h := Handler(Config{Settings: m.Current, URL: "https://ignored.example", Key: "ignored", App: "books", Who: signedIn})

	body := func() (*strings.Reader, string) {
		b, ct := form(t, map[string]string{"message": "The button is cut off", "page": "/settings"}, file{"shot.png", pic(t, "png")})
		return strings.NewReader(b.String()), ct
	}
	if code, out := do(h, "GET", "ada", nil, ""); code != 200 || out["enabled"] != false {
		t.Fatalf("nothing set up: %d %v", code, out)
	}
	b, ct := body()
	if code, _ := do(h, "POST", "ada", b, ct); code != http.StatusNotFound || len(fake.got) != 0 {
		t.Fatalf("sent while off: %d", code)
	}

	ctx := context.Background()
	if _, err := m.Update(ctx, "a1", Patch{Enabled: ptr(true), URL: ptr(srv.URL + "/api/v1/feedback"), Key: ptr("todo_pat_live")}); err != nil {
		t.Fatal(err)
	}
	if code, out := do(h, "GET", "ada", nil, ""); code != 200 || out["enabled"] != true {
		t.Fatalf("on: %d %v", code, out)
	}
	b, ct = body()
	if code, _ := do(h, "POST", "ada", b, ct); code != http.StatusCreated {
		t.Fatalf("send: %d", code)
	}
	if got := fake.got[0]; got.auth != "Bearer todo_pat_live" || len(got.files) != 1 || got.fields["message"] != "The button is cut off" {
		t.Fatalf("forwarded: %+v", got)
	}
	if _, ok := fake.got[0].fields["list"]; ok {
		t.Fatal("no list set, yet one was sent")
	}
	if _, err := m.Update(ctx, "a1", Patch{List: ptr("Bugs")}); err != nil {
		t.Fatal(err)
	}
	b, ct = body()
	if code, _ := do(h, "POST", "ada", b, ct); code != http.StatusCreated || fake.got[1].fields["list"] != "Bugs" {
		t.Fatalf("the list did not go along: %d %+v", code, fake.got[1].fields)
	}

	// Switched off: refused at once, with the address and key still stored.
	if _, err := m.Update(ctx, "a1", Patch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	b, ct = body()
	if code, _ := do(h, "POST", "ada", b, ct); code != http.StatusNotFound || len(fake.got) != 2 {
		t.Fatalf("sent after switching off: %d", code)
	}
}
