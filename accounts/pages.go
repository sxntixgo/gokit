package accounts

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/sxntixgo/gokit/oidc"
	"github.com/sxntixgo/gokit/setup"
)

// The addresses Pages serves.
const (
	SignInPath   = "/sign-in"
	RegisterPath = "/register"
	SetupPath    = "/setup"
)

// Page is what one of the pages shows. Its forms post to the page's own address,
// with the fields login, password, next, on register and setup also again (the
// password a second time), and on setup code.
type Page struct {
	Path     string // SignInPath, RegisterPath or SetupPath
	SSO      string // where "Sign in with SSO" goes, "" without it
	Register bool   // people can make an account
	Waits    bool   // after registering: the account waits, so there is no form
	Login    string // as typed before
	Next     string // where to go afterwards
	Error    string // text to show
}

// PagesConfig wires Pages; Render and Start are required.
type PagesConfig struct {
	// Render writes the page, in the app's own look.
	Render func(w http.ResponseWriter, status int, p Page)
	// Start begins the session of somebody whose password was right.
	Start func(w http.ResponseWriter, r *http.Request, a Account) error
	// SSOPath is where SSO starts, such as "/auth/login"; ?next= is added.
	SSOPath string
	// SSO reports whether to offer it on this request; nil asks the Manager's.
	SSO func(r *http.Request) bool
	// ClientIP is who asks, for the limit on tries; nil uses the connection's address.
	ClientIP func(r *http.Request) string
	// Else is asked when no account has this password, for a way in that is not
	// an account. nil: there is none.
	Else func(r *http.Request, login, password string) (Account, bool)
	// Explain is the text for ?error=reason, as an SSO that failed sends; nil or
	// "" shows nothing.
	Explain func(reason string) string
}

// Pages serves signing in, registering and the first setup as plain forms. The
// setup page is there only while the gate that StartGate made is pending; Gated
// sends everybody to it then. Requests from other sites can't post the forms.
func (l *Local) Pages(cfg PagesConfig) http.Handler {
	if cfg.SSO == nil {
		cfg.SSO = func(*http.Request) bool { return l.m.cfg.SSO() }
	}
	if cfg.ClientIP == nil {
		cfg.ClientIP = func(r *http.Request) string { return host(r.RemoteAddr) }
	}
	if cfg.Explain == nil {
		cfg.Explain = func(string) string { return "" }
	}
	p := &pages{l, cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+SignInPath, p.show)
	mux.HandleFunc("POST "+SignInPath, p.signIn)
	mux.HandleFunc("GET "+RegisterPath, p.show)
	mux.HandleFunc("POST "+RegisterPath, p.register)
	mux.HandleFunc("GET "+SetupPath, p.show)
	mux.HandleFunc("POST "+SetupPath, p.setup)
	return http.NewCrossOriginProtection().Handler(mux)
}

type pages struct {
	l   *Local
	cfg PagesConfig
}

func (p *pages) page(r *http.Request) Page {
	next := oidc.SafeNext(r.FormValue("next"))
	page := Page{Path: r.URL.Path, Login: r.PostFormValue("login"), Next: next, Register: p.l.m.CanRegister(r.Context()) == nil}
	if p.cfg.SSO(r) {
		page.SSO = p.cfg.SSOPath + "?next=" + url.QueryEscape(next)
	}
	return page
}

func (p *pages) show(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == SetupPath && !p.l.setupPending(r.Context()) {
		http.Redirect(w, r, SignInPath, http.StatusSeeOther)
		return
	}
	page := p.page(r)
	page.Error = p.cfg.Explain(r.URL.Query().Get("error"))
	if page.Path == RegisterPath && !page.Register {
		if err := p.l.m.CanRegister(r.Context()); errors.Is(err, ErrClosed) || errors.Is(err, ErrClosedBySSO) {
			page.Path, page.Error = SignInPath, sentence(err)
		}
	}
	p.cfg.Render(w, http.StatusOK, page)
}

func (p *pages) signIn(w http.ResponseWriter, r *http.Request) {
	login, password, ok := p.form(w, r)
	if !ok {
		return
	}
	a, err := p.l.SignIn(r.Context(), login, password, p.cfg.ClientIP(r))
	if errors.Is(err, ErrWrong) && p.cfg.Else != nil {
		if other, ok := p.cfg.Else(r, login, password); ok {
			a, err = other, nil
			p.l.forget("in:" + p.cfg.ClientIP(r))
		}
	}
	p.finish(w, r, a, err)
}

func (p *pages) register(w http.ResponseWriter, r *http.Request) {
	login, password, ok := p.form(w, r)
	if !ok {
		return
	}
	if _, err := p.l.Register(r.Context(), login, password, p.cfg.ClientIP(r)); err != nil {
		p.fail(w, r, err)
		return
	}
	page := p.page(r)
	page.Waits = true
	p.cfg.Render(w, http.StatusOK, page)
}

func (p *pages) setup(w http.ResponseWriter, r *http.Request) {
	login, password, ok := p.form(w, r)
	if !ok {
		return
	}
	gate := p.l.gate.Load()
	if gate == nil || !p.l.setupPending(r.Context()) {
		http.Redirect(w, r, SignInPath, http.StatusSeeOther)
		return
	}
	id, err := gate.Complete(r.Context(), r.PostFormValue("code"), setup.Input{Login: login, Password: password}, p.cfg.ClientIP(r))
	if errors.Is(err, setup.ErrDone) {
		http.Redirect(w, r, SignInPath, http.StatusSeeOther)
		return
	}
	var a Account
	if err == nil {
		a, err = p.l.store.Get(r.Context(), id)
	}
	p.finish(w, r, a, err)
}

var errDiffer = errors.New("the passwords don't match")

// form reads what was typed; when it answers false it has already replied.
func (p *pages) form(w http.ResponseWriter, r *http.Request) (login, password string, ok bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "send the form again", http.StatusBadRequest)
		return "", "", false
	}
	login, password = r.PostForm.Get("login"), r.PostForm.Get("password")
	if r.URL.Path != SignInPath && r.PostForm.Get("again") != password {
		p.fail(w, r, errDiffer)
		return "", "", false
	}
	return login, password, true
}

func (p *pages) finish(w http.ResponseWriter, r *http.Request, a Account, err error) {
	if err == nil {
		err = p.cfg.Start(w, r, a)
	}
	if err != nil {
		p.fail(w, r, err)
		return
	}
	http.Redirect(w, r, oidc.SafeNext(r.PostFormValue("next")), http.StatusSeeOther)
}

func (p *pages) fail(w http.ResponseWriter, r *http.Request, err error) {
	page, status := p.page(r), http.StatusInternalServerError
	page.Error = "The server could not do this. Try again in a moment."
	for known, code := range map[error]int{
		ErrWrong: 401, ErrWaiting: 403, ErrOff: 403, ErrClosed: 403, ErrClosedBySSO: 403, ErrTooMany: 429, ErrTaken: 409,
		ErrLogin: 400, ErrPassword: 400, errDiffer: 400, setup.ErrBadCode: 403, setup.ErrTooManyAttempts: 429,
	} {
		if errors.Is(err, known) {
			status, page.Error = code, sentence(known)
		}
	}
	switch bad := (*setup.InputError)(nil); {
	case errors.Is(err, setup.ErrBadCode):
		page.Error = "That is not the setup code. The server's log has it."
	case errors.Is(err, setup.ErrTooManyAttempts):
		page.Error = "Too many wrong codes. The log has a new one; wait a minute."
	case errors.As(err, &bad):
		status, page.Error = http.StatusBadRequest, sentence(bad)
	case status == http.StatusInternalServerError:
		slog.Error("accounts: sign-in page", "path", r.URL.Path, "error", err)
	}
	p.cfg.Render(w, status, page)
}

// sentence writes an error's text the way a page shows it.
func sentence(err error) string {
	text := err.Error()
	if text == "" {
		return ""
	}
	if text[0] >= 'a' && text[0] <= 'z' {
		text = string(text[0]-32) + text[1:]
	}
	return text + "."
}

// StartGate asks for the first admin when there is no other way in, and prints
// its one-time code to the log. Call it at startup and again after SSO was
// turned off: without an admin who has a password, nobody could sign in.
func (l *Local) StartGate(ctx context.Context) error {
	cfg := l.Setup()
	cfg.Audit = l.m.cfg.Audit
	gate, err := setup.New(ctx, cfg)
	if err != nil {
		return err
	}
	l.gate.Store(gate)
	return nil
}

func (l *Local) setupPending(ctx context.Context) bool {
	gate := l.gate.Load()
	if gate == nil {
		return false
	}
	pending, err := gate.Pending(ctx)
	return err == nil && pending
}

// Gated wraps the app: while the first setup is owed, page loads go to the setup
// page and other requests get 503, except those that allow lets through.
func (l *Local) Gated(next http.Handler, allow func(*http.Request) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == SetupPath || allow != nil && allow(r) || !l.setupPending(r.Context()):
			next.ServeHTTP(w, r)
		case r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") != "cors" && !isAPI(r.URL.Path):
			http.Redirect(w, r, SetupPath, http.StatusSeeOther)
		default:
			reply(w, http.StatusServiceUnavailable, problem("this server is not set up yet: open "+SetupPath))
		}
	})
}

func isAPI(path string) bool { return path == "/api" || strings.HasPrefix(path, "/api/") }

func host(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}
