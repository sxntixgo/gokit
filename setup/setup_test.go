package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/audit"
)

// --- test doubles ---------------------------------------------------------

type recSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *recSink) Record(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

func (s *recSink) all() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Event(nil), s.events...)
}

// dump renders every event for substring assertions (a password must never appear).
func (s *recSink) dump() string { return fmt.Sprintf("%+v", s.all()) }

type logs struct {
	mu sync.Mutex
	sb strings.Builder
}

func (l *logs) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.sb, format+"\n", args...)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sb.String()
}

func (l *logs) lines() []string {
	s := strings.TrimSuffix(l.String(), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// codeRE matches the exact line New prints while setup is pending.
var codeRE = regexp.MustCompile(`^setup: no admin yet — open (/[^ ]*) and enter code ([0-9A-Z]{4}-[0-9A-Z]{4}-[0-9A-Z]{4})$`)

// lastCode returns the dash-free code from the newest log line.
func lastCode(t *testing.T, l *logs) string {
	t.Helper()
	lines := l.lines()
	if len(lines) == 0 {
		t.Fatal("no setup code was printed")
	}
	m := codeRE.FindStringSubmatch(lines[len(lines)-1])
	if m == nil {
		t.Fatalf("last log line %q is not the setup line", lines[len(lines)-1])
	}
	return strings.ReplaceAll(m[2], "-", "")
}

type gateOpts struct {
	needed func(context.Context) (bool, error)
	create func(context.Context, Input) (string, error)
	now    func() time.Time
	sink   *recSink
	path   string
	allow  []string
	logf   *logs
}

func newGate(t *testing.T, o gateOpts) (*Gate, *logs, *int32) {
	t.Helper()
	lg := o.logf
	if lg == nil {
		lg = &logs{}
	}
	var neededCalls int32
	if o.needed == nil {
		o.needed = func(context.Context) (bool, error) { return true, nil }
	}
	baseNeeded := o.needed
	if o.create == nil {
		o.create = func(_ context.Context, in Input) (string, error) { return "u-" + in.Login, nil }
	}
	var snk audit.Sink
	if o.sink != nil {
		snk = o.sink
	}
	g, err := New(context.Background(), Config{
		Needed: func(ctx context.Context) (bool, error) {
			atomic.AddInt32(&neededCalls, 1)
			return baseNeeded(ctx)
		},
		Create: o.create,
		Logf:   lg.printf,
		Path:   o.path,
		Allow:  o.allow,
		Audit:  snk,
		Now:    o.now,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g, lg, &neededCalls
}

// --- code: format, entropy, normalisation ----------------------------------

const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func TestCodeFormatAndEntropy(t *testing.T) {
	seen := map[string]bool{}
	chars := map[byte]bool{}
	for range 500 {
		g, lg, _ := newGate(t, gateOpts{})
		if len(g.code) != 12 {
			t.Fatalf("code %q: want 12 characters", g.code)
		}
		for i := range len(g.code) {
			if !strings.ContainsRune(crockfordAlphabet, rune(g.code[i])) {
				t.Fatalf("code %q: character %q is not Crockford base32", g.code, g.code[i])
			}
			chars[g.code[i]] = true
		}
		line := lg.lines()[0]
		if want := "setup: no admin yet — open /setup and enter code " +
			g.code[0:4] + "-" + g.code[4:8] + "-" + g.code[8:12]; line != want {
			t.Fatalf("log line:\n got %q\nwant %q", line, want)
		}
		if seen[g.code] {
			t.Fatalf("code %q was generated twice in 500 draws", g.code)
		}
		seen[g.code] = true
	}
	if len(chars) < 32 {
		t.Fatalf("only %d of the 32 alphabet symbols ever appeared — not uniform", len(chars))
	}
}

func TestCodeAcceptedCaseInsensitiveWithoutDashes(t *testing.T) {
	g, lg, _ := newGate(t, gateOpts{})
	code := lastCode(t, lg)
	lower := strings.ToLower(code[0:4] + "-" + code[4:8] + "-" + code[8:12])
	if _, err := g.Complete(context.Background(), lower, Input{"root", "x"}, "::1"); err != nil {
		t.Fatalf("Complete with lowercase dashed code: %v", err)
	}
}

// --- New and Pending --------------------------------------------------------

func TestNewValidatesConfig(t *testing.T) {
	if _, err := New(context.Background(), Config{Create: func(context.Context, Input) (string, error) { return "", nil }}); err == nil {
		t.Error("New without Needed should fail")
	}
	if _, err := New(context.Background(), Config{Needed: func(context.Context) (bool, error) { return true, nil }}); err == nil {
		t.Error("New without Create should fail")
	}
	want := errors.New("db down")
	_, err := New(context.Background(), Config{
		Needed: func(context.Context) (bool, error) { return false, want },
		Create: func(context.Context, Input) (string, error) { return "", nil },
	})
	if !errors.Is(err, want) {
		t.Errorf("New with failing Needed = %v, want it to wrap %v", err, want)
	}
}

func TestEnvBootstrapStartsDone(t *testing.T) {
	lg := &logs{}
	g, _, calls := newGate(t, gateOpts{
		needed: func(context.Context) (bool, error) { return false, nil },
		logf:   lg,
	})
	if len(lg.lines()) != 0 {
		t.Errorf("nothing must be printed when an admin already exists, got %q", lg.String())
	}
	if !g.Done() {
		t.Error("Done() = false, want true when Needed said no")
	}
	if pending, err := g.Pending(context.Background()); pending || err != nil {
		t.Errorf("Pending = %v, %v; want false, nil", pending, err)
	}
	if n := atomic.LoadInt32(calls); n != 1 {
		t.Errorf("Needed ran %d times, want 1 (done is cached from New on)", n)
	}
}

func TestPendingCachesDone(t *testing.T) {
	g, lg, calls := newGate(t, gateOpts{})
	if pending, err := g.Pending(context.Background()); !pending || err != nil {
		t.Fatalf("Pending = %v, %v; want true, nil", pending, err)
	}
	before := atomic.LoadInt32(calls)
	if _, err := g.Complete(context.Background(), lastCode(t, lg), Input{"root", "pw"}, "::1"); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	for range 3 {
		if pending, err := g.Pending(context.Background()); pending || err != nil {
			t.Fatalf("Pending after completion = %v, %v; want false, nil", pending, err)
		}
	}
	if n := atomic.LoadInt32(calls); n != before {
		t.Errorf("Needed ran again after setup was done (%d → %d)", before, n)
	}
	if !g.Done() {
		t.Error("Done() = false after completion")
	}
}

// --- Middleware -------------------------------------------------------------

func TestMiddlewareWhilePending(t *testing.T) {
	g, _, _ := newGate(t, gateOpts{allow: []string{"/static/", "/healthz"}})
	handled := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("app")) })
	mw := g.Middleware(handled)

	get := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://x"+path, nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, r)
		return rec
	}
	wantPass := func(method, path string) {
		if rec := get(method, path); rec.Code != 200 || rec.Body.String() != "app" {
			t.Errorf("%s %s: got %d %q, want the app to handle it", method, path, rec.Code, rec.Body)
		}
	}
	wantBlocked := func(method, path string) {
		rec := get(method, path)
		if rec.Code != http.StatusServiceUnavailable || strings.TrimSpace(rec.Body.String()) != `{"error":"setup_required"}` {
			t.Errorf("%s %s: got %d %q, want 503 setup_required", method, path, rec.Code, rec.Body)
		}
	}

	wantPass("GET", "/setup")            // the setup page itself
	wantPass("GET", "/api/setup/status") // the gate's own endpoints, mounted under the API
	wantPass("POST", "/api/setup/complete")
	wantPass("GET", "/static/app.css") // Allow prefixes
	wantPass("GET", "/healthz")

	wantBlocked("GET", "/api/tasks") // other API paths
	wantBlocked("POST", "/login")    // non-page methods cannot be redirected

	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec := get(m, "/dashboard")
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/setup" {
			t.Errorf("%s /dashboard: got %d loc=%q, want 303 → /setup", m, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestMiddlewareAfterDoneIsPassThrough(t *testing.T) {
	g, lg, calls := newGate(t, gateOpts{})
	if _, err := g.Complete(context.Background(), lastCode(t, lg), Input{"root", "pw"}, "::1"); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	before := atomic.LoadInt32(calls)
	handled := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("app")) })
	mw := g.Middleware(handled)
	for _, r := range []*http.Request{
		httptest.NewRequest(http.MethodGet, "http://x/", nil),
		httptest.NewRequest(http.MethodGet, "http://x/api/tasks", nil),
		httptest.NewRequest(http.MethodPost, "http://x/login", nil),
	} {
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, r)
		if rec.Code != 200 || rec.Body.String() != "app" {
			t.Errorf("%s %s: got %d %q, want pass-through", r.Method, r.URL.Path, rec.Code, rec.Body)
		}
	}
	if n := atomic.LoadInt32(calls); n != before {
		t.Errorf("middleware queried Needed on a finished gate (%d → %d)", before, n)
	}
}

// --- Complete ---------------------------------------------------------------

func TestCompleteSuccessAuditsAndKeepsPasswordOut(t *testing.T) {
	const password = "S3cret-Pencil-Trout!"
	snk := &recSink{}
	var got Input
	var createCalls int32
	g, lg, _ := newGate(t, gateOpts{sink: snk, create: func(_ context.Context, in Input) (string, error) {
		atomic.AddInt32(&createCalls, 1)
		got = in
		return "u-" + in.Login, nil
	}})
	code := lastCode(t, lg)

	uid, err := g.Complete(context.Background(), code, Input{"admin", password}, "203.0.113.7")
	if err != nil || uid != "u-admin" {
		t.Fatalf("Complete = %q, %v; want u-admin, nil", uid, err)
	}
	if got != (Input{"admin", password}) {
		t.Errorf("Create saw %+v, want the input verbatim", got)
	}

	events := snk.all()
	if len(events) != 1 || events[0].Type != "setup.completed" {
		t.Fatalf("events = %+v, want exactly one setup.completed", events)
	}
	e := events[0]
	if e.UserID != "u-admin" || e.Login != "admin" || e.IP != "203.0.113.7" {
		t.Errorf("completed event = %+v, want UserID/Login/IP filled", e)
	}

	// The password never appears in any output of the gate.
	if all := lg.String() + snk.dump(); strings.Contains(all, password) {
		t.Errorf("password leaked into logs or events: %s", all)
	}

	// A second Complete is refused without calling Create again.
	if _, err := g.Complete(context.Background(), code, Input{"x", "y"}, "::1"); !errors.Is(err, ErrDone) {
		t.Errorf("second Complete = %v, want ErrDone", err)
	}
	if n := atomic.LoadInt32(&createCalls); n != 1 {
		t.Errorf("Create ran %d times, want exactly 1", n)
	}
}

func TestCompleteWrongCodeAuditsBadCode(t *testing.T) {
	snk := &recSink{}
	g, lg, _ := newGate(t, gateOpts{sink: snk})
	if _, err := g.Complete(context.Background(), "0000-0000-0000", Input{"a", "b"}, "198.51.100.2"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("wrong code = %v, want ErrBadCode", err)
	}
	events := snk.all()
	if len(events) != 1 || events[0].Type != "setup.bad_code" || events[0].IP != "198.51.100.2" {
		t.Fatalf("events = %+v, want one setup.bad_code with the IP", events)
	}
	if len(lg.lines()) != 1 { // one wrong code must not rotate or print anything new
		t.Errorf("log = %q, want only the original line", lg.String())
	}
	// The real code still works afterwards.
	if _, err := g.Complete(context.Background(), lastCode(t, lg), Input{"admin", "pw"}, "::1"); err != nil {
		t.Fatalf("Complete with the right code after one miss: %v", err)
	}
}

func TestRotationAndLockoutWindow(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	g, lg, _ := newGate(t, gateOpts{now: func() time.Time { return now }})
	oldCode := lastCode(t, lg)

	for range 5 {
		if _, err := g.Complete(context.Background(), "wrongcodeXXXXXXXXX", Input{"a", "b"}, "::1"); !errors.Is(err, ErrBadCode) {
			t.Fatalf("attempt with wrong code = %v, want ErrBadCode", err)
		}
	}
	lines := lg.lines()
	if len(lines) != 2 {
		t.Fatalf("log after 5 misses:\n%s\nwant the setup line printed again", strings.Join(lines, "\n"))
	}
	newCode := lastCode(t, lg)
	if newCode == oldCode {
		t.Fatal("the code was not rotated")
	}

	// Locked for one minute: even the fresh code answers 429's error.
	for _, c := range []string{oldCode, newCode} {
		now = now.Add(25 * time.Second) // t+25 and t+50 — both inside the window
		if _, err := g.Complete(context.Background(), c, Input{"a", "b"}, "::1"); !errors.Is(err, ErrTooManyAttempts) {
			t.Fatalf("attempt inside the lockout window = %v, want ErrTooManyAttempts", err)
		}
	}

	// After the minute the new code works again; the old one is gone.
	now = now.Add(31 * time.Second)
	if _, err := g.Complete(context.Background(), oldCode, Input{"a", "b"}, "::1"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("old code after lockout = %v, want ErrBadCode", err)
	}
	if _, err := g.Complete(context.Background(), newCode, Input{"admin", "pw"}, "::1"); err != nil {
		t.Fatalf("new code after lockout: %v", err)
	}
}

func TestConcurrentCompleteCallsCreateOnce(t *testing.T) {
	var createCalls int32
	g, lg, _ := newGate(t, gateOpts{create: func(context.Context, Input) (string, error) {
		atomic.AddInt32(&createCalls, 1)
		return "u-admin", nil
	}})
	code := lastCode(t, lg)

	var wins, dones int32
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			uid, err := g.Complete(context.Background(), code, Input{"admin", "pw"}, "::1")
			switch {
			case err == nil && uid != "":
				atomic.AddInt32(&wins, 1)
			case errors.Is(err, ErrDone):
				atomic.AddInt32(&dones, 1)
			default:
				t.Errorf("concurrent Complete = %q, %v; want a win or ErrDone", uid, err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || dones != 1 {
		t.Errorf("wins=%d doneErrs=%d, want exactly one of each", wins, dones)
	}
	if n := atomic.LoadInt32(&createCalls); n != 1 {
		t.Errorf("Create ran %d times, want exactly 1", n)
	}
}

// --- Handlers ---------------------------------------------------------------

func postJSON(t *testing.T, h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "http://x/api/setup/complete", strings.NewReader(body))
	r.RemoteAddr = "203.0.113.9:52000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestHandleStatusJSON(t *testing.T) {
	g, lg, _ := newGate(t, gateOpts{})
	get := func(method string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		g.HandleStatus(rec, httptest.NewRequest(method, "http://x/api/setup/status", nil))
		return rec
	}
	if ct := get(http.MethodGet).Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("status Content-Type = %q", ct)
	}
	rec := get(http.MethodGet)
	if got := strings.TrimSpace(rec.Body.String()); got != `{"setup_required":true}` {
		t.Fatalf("status while pending = %s, want {\"setup_required\":true}", got)
	}
	if _, err := g.Complete(context.Background(), lastCode(t, lg), Input{"admin", "pw"}, "::1"); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	rec = get(http.MethodGet)
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"setup_required":false}` {
		t.Fatalf("status after setup = %d %s, want 200 {\"setup_required\":false}", rec.Code, rec.Body)
	}
	if rec := get(http.MethodPost); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status = %d, want 405", rec.Code)
	}
}

func TestHandleCompleteJSONShapes(t *testing.T) {
	const password = "correct horse battery staple"
	snk := &recSink{}
	var createErr error
	g, lg, _ := newGate(t, gateOpts{sink: snk, create: func(context.Context, Input) (string, error) {
		if createErr != nil {
			return "", createErr
		}
		return "u-7", nil
	}})
	code := lastCode(t, lg)
	body := func(c string) string {
		b, _ := json.Marshal(map[string]string{"code": c, "login": "admin", "password": password})
		return string(b)
	}

	if rec := postJSON(t, g.HandleComplete, `not json`); rec.Code != http.StatusBadRequest ||
		strings.TrimSpace(rec.Body.String()) != `{"error":"bad_json"}` {
		t.Errorf("malformed body = %d %s", rec.Code, rec.Body)
	}
	if rec := postJSON(t, g.HandleComplete, body(code)); rec.Code != http.StatusCreated ||
		strings.TrimSpace(rec.Body.String()) != `{"user_id":"u-7"}` {
		t.Fatalf("success = %d %s, want 201 {\"user_id\":\"u-7\"}", rec.Code, rec.Body)
	}

	// Completed: the endpoint is gone; no password anywhere.
	if rec := postJSON(t, g.HandleComplete, body(code)); rec.Code != http.StatusNotFound ||
		strings.TrimSpace(rec.Body.String()) != `{"error":"not_found"}` {
		t.Errorf("complete after setup = %d %s, want 404 not_found", rec.Code, rec.Body)
	}
	if all := lg.String() + snk.dump(); strings.Contains(all, password) {
		t.Errorf("password leaked into logs or events: %s", all)
	}

	// Error mapping, on fresh gates.
	want := func(t *testing.T, createErr error, send string, wantStatus int, wantBody string) {
		t.Helper()
		g2, lg2, _ := newGate(t, gateOpts{create: func(context.Context, Input) (string, error) {
			return "", createErr
		}})
		if send == "code" {
			send = lastCode(t, lg2)
		}
		rec := postJSON(t, g2.HandleComplete, body(send))
		if rec.Code != wantStatus || strings.TrimSpace(rec.Body.String()) != wantBody {
			t.Errorf("got %d %s, want %d %s", rec.Code, rec.Body, wantStatus, wantBody)
		}
	}
	want(t, nil, "0HNO-0HNO-0HNO", http.StatusForbidden, `{"error":"bad_code"}`)
	want(t, ErrDone, "code", http.StatusConflict, `{"error":"already_set_up"}`)
	want(t, &InputError{Reason: "password must be at least 12 characters"}, "code",
		http.StatusBadRequest, `{"error":"password must be at least 12 characters"}`)

	g3, lg3, _ := newGate(t, gateOpts{create: func(context.Context, Input) (string, error) {
		return "", errors.New("users: insert: constraint failed")
	}})
	rec := postJSON(t, g3.HandleComplete, body(lastCode(t, lg3)))
	if rec.Code != http.StatusInternalServerError || strings.TrimSpace(rec.Body.String()) != `{"error":"setup_failed"}` {
		t.Errorf("Create failure = %d %s, want 500 setup_failed", rec.Code, rec.Body)
	}

	// Wrong method.
	rec = httptest.NewRecorder()
	g3.HandleComplete(rec, httptest.NewRequest(http.MethodGet, "http://x/api/setup/complete", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET complete = %d, want 405", rec.Code)
	}
}
