package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sxntixgo/gokit/setup"
)

type site struct {
	l     *Local
	store *table
	sso   *bool
	h     http.Handler
	last  Page
	in    string // the account whose session started
}

func newSite(t *testing.T) *site {
	t.Helper()
	s := &site{}
	s.l, s.store, s.sso, _ = newLocal()
	s.h = s.l.Pages(PagesConfig{
		Render:  func(w http.ResponseWriter, status int, p Page) { s.last = p; w.WriteHeader(status) },
		Start:   func(_ http.ResponseWriter, _ *http.Request, a Account) error { s.in = a.Login; return nil },
		SSOPath: "/auth/login",
		Else: func(_ *http.Request, login, password string) (Account, bool) {
			return Account{Login: "door"}, password == "the other door"
		},
		Explain: func(reason string) string { return map[string]string{"away": "No answer."}[reason] },
	})
	return s
}

func (s *site) get(path string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	return w
}

func (s *site) post(path string, fields ...string) *httptest.ResponseRecorder {
	form := url.Values{}
	for i := 0; i < len(fields); i += 2 {
		form.Set(fields[i], fields[i+1])
	}
	r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	return w
}

func TestPagesRegisterAndSignIn(t *testing.T) {
	s := newSite(t)
	if w := s.get("/sign-in?next=/reports&error=away"); w.Code != 200 || !s.last.Register || s.last.SSO != "" || s.last.Next != "/reports" || s.last.Error != "No answer." {
		t.Errorf("sign-in = %d %+v", w.Code, s.last)
	}
	if w := s.post("/register", "login", "uma", "password", good, "again", "other"); w.Code != 400 || s.last.Login != "uma" || !strings.Contains(s.last.Error, "match") {
		t.Errorf("two passwords = %d %+v", w.Code, s.last)
	}
	if w := s.post("/register", "login", "uma", "password", good, "again", good); w.Code != 200 || !s.last.Waits || s.in != "" {
		t.Errorf("register = %d %+v, session of %q", w.Code, s.last, s.in)
	}
	if w := s.post("/sign-in", "login", "uma", "password", good); w.Code != 403 || s.last.Error != "An admin has to accept your account first." || s.in != "" {
		t.Errorf("waiting = %d %+v", w.Code, s.last)
	}
	a, _, _ := s.store.ByLogin(context.Background(), "uma")
	_ = s.store.SetStatus(context.Background(), a.ID, Active)
	if w := s.post("/sign-in", "login", "uma", "password", "nope", "next", "/x"); w.Code != 401 || s.last.Login != "uma" || s.last.Next != "/x" {
		t.Errorf("wrong = %d %+v", w.Code, s.last)
	}
	if w := s.post("/sign-in", "login", "uma", "password", good, "next", "/reports"); w.Code != 303 || w.Header().Get("Location") != "/reports" || s.in != "uma" {
		t.Errorf("accepted = %d to %q, session of %q", w.Code, w.Header().Get("Location"), s.in)
	}
	if w := s.post("/sign-in", "login", "uma", "password", good, "next", "//evil.example"); w.Header().Get("Location") != "/" {
		t.Errorf("next led to %q", w.Header().Get("Location"))
	}
	if s.post("/sign-in", "login", "x", "password", "the other door"); s.in != "door" {
		t.Errorf("Else was not asked: session of %q", s.in)
	}
}

func TestPagesWithSSO(t *testing.T) {
	s := newSite(t)
	*s.sso = true
	if s.get("/sign-in?next=/a%26b"); s.last.SSO != "/auth/login?next=%2Fa%26b" || s.last.Register {
		t.Errorf("sign-in = %+v", s.last)
	}
	if s.get("/register"); s.last.Path != "/sign-in" || s.last.Error != "Sign in with single sign-on instead." {
		t.Errorf("register = %+v", s.last)
	}
	if w := s.post("/register", "login", "uma", "password", good, "again", good); w.Code != 403 || len(s.store.rows) != 0 {
		t.Errorf("POST register = %d, %d accounts", w.Code, len(s.store.rows))
	}
}

func TestPagesRefuseOtherSites(t *testing.T) {
	s := newSite(t)
	r := httptest.NewRequest("POST", "/sign-in", strings.NewReader("login=a&password=b"))
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	s.h.ServeHTTP(w, r)
	if w.Code != 403 || s.last.Path != "" {
		t.Errorf("cross-site = %d %+v", w.Code, s.last)
	}
}

func TestPagesHideAServerError(t *testing.T) {
	s := newSite(t)
	h := s.l.Pages(PagesConfig{Render: func(w http.ResponseWriter, status int, p Page) { s.last = p; w.WriteHeader(status) },
		Start: func(http.ResponseWriter, *http.Request, Account) error { return errors.New("secret detail") },
		Else:  func(*http.Request, string, string) (Account, bool) { return Account{}, true }})
	s.h = h
	if w := s.post("/sign-in", "login", "a", "password", "b"); w.Code != 500 || strings.Contains(s.last.Error, "secret") {
		t.Errorf("= %d %+v", w.Code, s.last)
	}
}

func TestTheFirstSetup(t *testing.T) {
	s, ctx := newSite(t), context.Background()
	if w := s.get("/setup"); w.Code != 303 {
		t.Errorf("setup without a gate = %d; want a redirect", w.Code)
	}
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	gated := s.l.Gated(inner, func(r *http.Request) bool { return r.URL.Path == "/healthz" })
	code := func(path string) int {
		w := httptest.NewRecorder()
		gated.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w.Code
	}
	if code("/") != 204 {
		t.Error("closed without a gate")
	}
	*s.sso = true
	if err := s.l.StartGate(ctx); err != nil || code("/") != 204 {
		t.Errorf("with SSO the app is closed: %v", err)
	}
	*s.sso = false // an admin turned it off, and nobody has a password
	if err := s.l.StartGate(ctx); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/": 303, "/api/x": 503, "/healthz": 204, "/setup": 204} {
		if got := code(path); got != want {
			t.Errorf("%s = %d; want %d", path, got, want)
		}
	}
	if w := s.get("/setup"); w.Code != 200 || s.last.Path != "/setup" {
		t.Errorf("GET setup = %d %+v", w.Code, s.last)
	}
	if w := s.post("/setup", "login", "ada", "password", good, "again", good, "code", "WRONG"); w.Code != 403 || !strings.Contains(s.last.Error, "setup code") {
		t.Errorf("a wrong code = %d %+v", w.Code, s.last)
	}
	if _, err := s.l.Setup().Create(ctx, setupInput("ada")); err != nil {
		t.Fatal(err)
	}
	if code("/") != 204 {
		t.Error("still closed after the first admin")
	}
	if w := s.post("/setup", "login", "eve", "password", good, "again", good, "code", "WRONG"); w.Code != 303 {
		t.Errorf("setup afterwards = %d; want a redirect", w.Code)
	}
}

func TestSetupWithTheCode(t *testing.T) {
	s := newSite(t)
	printed := gateWithCode(t, s.l)
	if w := s.post("/setup", "login", "ada", "password", "short", "again", "short", "code", printed()); w.Code != 400 || !strings.Contains(s.last.Error, "10 characters") {
		t.Errorf("a short password = %d %+v", w.Code, s.last)
	}
	if w := s.post("/setup", "login", "ada", "password", good, "again", good, "code", printed()); w.Code != 303 || s.in != "ada" {
		t.Errorf("setup = %d, session of %q, %+v", w.Code, s.in, s.last)
	}
}

func setupInput(login string) setup.Input { return setup.Input{Login: login, Password: good} }

// gateWithCode starts the gate and reads its code where an owner would: in the log.
func gateWithCode(t *testing.T, l *Local) func() string {
	t.Helper()
	var line string
	cfg := l.Setup()
	cfg.Logf = func(format string, args ...any) { line = fmt.Sprintf(format, args...) }
	gate, err := setup.New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	l.gate.Store(gate)
	return func() string { return line[strings.LastIndex(line, " ")+1:] }
}
