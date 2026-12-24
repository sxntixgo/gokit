// Package setup gates a fresh install until its first local admin exists:
// while no admin is there, the app shows a /setup page and only someone who
// can read the server's log — where a one-time code was printed — may create
// that account from the browser. Once an admin exists the gate opens for good
// and costs nothing per request.
//
//	gate, err := setup.New(ctx, setup.Config{
//	    Needed: func(ctx context.Context) (bool, error) { // the app's query
//	        var n int
//	        err := db.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE is_admin`).Scan(&n)
//	        return n == 0, err
//	    },
//	    Create: createFirstAdmin, // one transaction that re-checks "no admin"
//	    Allow:  []string{"/static/", "/healthz"},
//	})
//	if err != nil {
//	    return err
//	}
//	h := gate.Middleware(mux) // wrap the whole app
//	mux.Handle("/setup", setupPage(gate))                  // render the form
//	mux.HandleFunc("GET /api/setup/status", gate.HandleStatus)
//	mux.HandleFunc("POST /api/setup/complete", gate.HandleComplete)
//
// The code is crypto-random, lives only in memory and goes to Logf exactly
// once per generation (and again after 5 wrong tries rotate it). The two API
// paths above are fixed — the middleware lets precisely those through while
// pending; everything else under APIPrefix answers 503 setup_required and
// page requests redirect 303 to Path. After completion Done() is true
// forever (so the app should 404 its own /setup page), HandleComplete
// answers 404, Middleware passes every request through without a DB query,
// and an app that bootstraps an admin from env at startup sees Needed false:
// nothing is printed and nothing is blocked.
package setup

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sxntixgo/gokit/audit"
)

// Defaults for Config.
const (
	DefaultPath      = "/setup"
	DefaultAPIPrefix = "/api/"

	maxBadCodes   = 5           // wrong codes before rotation + lockout
	lockoutWindow = time.Minute // how long attempts are refused after rotating
	maxBodyBytes  = 1 << 20     // the setup form is small; refuse anything else
)

// crockford is Crockford's base32 alphabet (no I, L, O or U): a code read off
// a terminal stays unambiguous when typed in.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	// ErrDone reports that setup is over: an admin already exists. Apps
	// return it from Config.Create when their transaction's re-check finds
	// one, and Complete returns it for any attempt after completion.
	ErrDone = errors.New("setup: already set up")
	// ErrBadCode refuses Complete with a wrong setup code (HTTP 403).
	ErrBadCode = errors.New("setup: wrong setup code")
	// ErrTooManyAttempts refuses Complete during the one-minute lockout that
	// follows maxBadCodes wrong codes (HTTP 429). The code was rotated.
	ErrTooManyAttempts = errors.New("setup: too many wrong codes; a new one was printed to the log, try again in a minute")
)

// Input is what the setup form sends and Config.Create receives. Strength
// rules are the app's business: validate them inside Create and refuse with
// an *InputError — HandleComplete answers 400 carrying its Reason verbatim.
type Input struct {
	Login    string
	Password string
}

// InputError is what Config.Create returns to reject the login or password.
// Its Reason goes to the browser as-is, so it must never quote the password.
type InputError struct{ Reason string }

func (e *InputError) Error() string { return e.Reason }

// Config wires a Gate. Needed and Create are required; the zero value of
// every other field is a valid default.
type Config struct {
	// Needed reports true while no admin exists — the app's own query.
	Needed func(ctx context.Context) (bool, error)
	// Create makes the first local admin in ONE transaction that re-checks
	// "no admin" and returns ErrDone if one appeared meanwhile; it rejects a
	// weak login or password with an *InputError. It returns the new user's id.
	Create func(ctx context.Context, in Input) (userID string, err error)
	// Logf is where the setup code is printed; default log.Printf.
	Logf func(format string, args ...any)
	// Path is the app's setup page; default DefaultPath ("/setup").
	Path string
	// APIPrefix marks the app's API paths; default DefaultAPIPrefix ("/api/").
	APIPrefix string
	// Allow lists path prefixes still served while setup is pending — static
	// assets and health checks, e.g. "/static/" and "/healthz".
	Allow []string
	// Audit receives setup.completed (UserID, Login, IP) and setup.bad_code
	// (IP). A password never reaches an event. nil records nothing.
	Audit audit.Sink
	// Now defaults to time.Now; tests supply a fake clock.
	Now func() time.Time
}

// Gate is the first-run gate: pending until Create succeeds once, then open
// for good. Safe for concurrent use.
type Gate struct {
	needed    func(ctx context.Context) (bool, error)
	create    func(ctx context.Context, in Input) (string, error)
	logf      func(format string, args ...any)
	path      string
	apiPrefix string
	statusP   string // apiPrefix + "setup/status" — fixed mount points…
	completeP string // apiPrefix + "setup/complete" …the middleware lets through
	allow     []string
	sink      audit.Sink
	now       func() time.Time

	finished atomic.Bool // true once setup is done: never queried again

	mu          sync.Mutex // serialises Complete; guards the code below
	code        string     // pending one-time code, "" once finished or rotated-in
	bad         int        // wrong codes since the last rotation or success
	lockedUntil time.Time  // zero, or refuse attempts before this instant
}

// New reports whether setup is needed (Needed's first answer) and, while it
// is, generates the one-time code and prints the single log line telling
// someone with shell access to open the page. A Needed failure aborts startup:
// an app that cannot ask its own database for admins should not serve.
func New(ctx context.Context, cfg Config) (*Gate, error) {
	if cfg.Needed == nil {
		return nil, errors.New("setup: Config.Needed is required")
	}
	if cfg.Create == nil {
		return nil, errors.New("setup: Config.Create is required")
	}
	g := &Gate{
		needed: cfg.Needed, create: cfg.Create, logf: cfg.Logf,
		path:      orDefault(cfg.Path, DefaultPath),
		apiPrefix: orDefault(cfg.APIPrefix, DefaultAPIPrefix),
		allow:     cfg.Allow,
		sink:      cfg.Audit,
		now:       cfg.Now,
	}
	if g.logf == nil {
		g.logf = log.Printf
	}
	if !strings.HasSuffix(g.apiPrefix, "/") {
		g.apiPrefix += "/"
	}
	g.statusP, g.completeP = g.apiPrefix+"setup/status", g.apiPrefix+"setup/complete"
	if g.now == nil {
		g.now = time.Now
	}

	needed, err := g.needed(ctx)
	if err != nil {
		return nil, fmt.Errorf("setup: checking for an existing admin: %w", err)
	}
	switch needed {
	case false:
		g.finished.Store(true) // env bootstrap or a used install: silent and open
	case true:
		if err := g.rotate(); err != nil {
			return nil, err
		}
	}
	return g, nil
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// Pending reports whether setup is still owed. The answer sticks at false:
// once an admin exists the app's Needed query never runs again.
func (g *Gate) Pending(ctx context.Context) (bool, error) {
	if g.finished.Load() {
		return false, nil
	}
	needed, err := g.needed(ctx)
	if err != nil {
		return false, fmt.Errorf("setup: checking for an existing admin: %w", err)
	}
	if !needed {
		g.finish() // created out of band (another process, a migration): open the gate
	}
	return needed, nil
}

// Done is Pending's cheap inverse: true once setup happened. The app's Path
// handler should serve 404 when it reports true — after completion the page
// has nothing left to do but invite guessing.
func (g *Gate) Done() bool { return g.finished.Load() }

// finish opens the gate and forgets the code: it had one purpose and served it.
func (g *Gate) finish() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.finishLocked()
}

// finishLocked is finish for callers that already hold g.mu (Complete does).
func (g *Gate) finishLocked() {
	g.code = ""
	g.finished.Store(true)
}

// rotate draws a fresh code, stores it as the live one and prints the line
// that makes it usable. New calls it before publishing the Gate; Complete
// calls it under g.mu after maxBadCodes wrong tries — so the printed code is
// always the live one.
func (g *Gate) rotate() error {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return fmt.Errorf("setup: reading randomness for the setup code: %w", err)
	}
	code := make([]byte, len(b))
	for i, v := range b {
		code[i] = crockford[v&31] // 5 unbiased bits per byte: one uniform symbol each
	}
	g.code = string(code)
	d := g.code // displayed as XXXX-XXXX-XXXX; comparison ignores the dashes
	g.logf("setup: no admin yet — open %s and enter code %s-%s-%s", g.path, d[0:4], d[4:8], d[8:12])
	return nil
}

// codeMatches compares typed input to the live code case-insensitively with
// dashes removed, in constant time. A wrong length fails on length alone —
// the code's length is public anyway (it is printed masked).
func (g *Gate) codeMatches(typed string) bool {
	t := strings.Map(func(r rune) rune {
		switch {
		case r == '-':
			return -1
		case r >= 'a' && r <= 'z':
			return r - 32
		}
		return r
	}, typed)
	if len(t) != len(g.code) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(t), []byte(g.code)) == 1
}

// Complete creates the first admin if code is the printed setup code. It is
// serialised by an in-process mutex, so two racing browsers mean one Create;
// across processes the app's own transaction re-check keeps the same promise
// (ErrDone from Create → ErrDone here). Errors: ErrDone after completion or
// when Create found an admin already there, ErrBadCode for a wrong code (each
// miss audits setup.bad_code and the fifth rotates the code and starts the
// one-minute lockout), ErrTooManyAttempts inside that window, whatever Create
// returns otherwise — an *InputError included. Success records
// setup.completed (UserID, Login, IP) and closes the gate forever; a password
// appears in no event, error or log line on every path.
func (g *Gate) Complete(ctx context.Context, code string, in Input, ip string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.finished.Load() {
		return "", ErrDone
	}
	now := g.now()
	if !g.lockedUntil.IsZero() && !now.Before(g.lockedUntil) {
		g.lockedUntil = time.Time{} // window over; the rotated code gets fresh tries
	}
	if !g.lockedUntil.IsZero() {
		return "", ErrTooManyAttempts
	}
	if !g.codeMatches(code) {
		audit.Activity(ctx, g.sink, audit.Event{Type: "setup.bad_code", IP: ip})
		g.bad++
		if g.bad == maxBadCodes {
			g.bad = 0 // the new code starts its own budget…
			g.lockedUntil = now.Add(lockoutWindow)
			if err := g.rotate(); err != nil { // …and the line printing it is part of this attempt
				return "", err
			}
		}
		return "", ErrBadCode
	}
	userID, err := g.create(ctx, in)
	switch {
	case errors.Is(err, ErrDone):
		g.finishLocked() // someone else's admin won the race; status must flip to done too
		return "", ErrDone
	case err != nil:
		return "", err // app's verdict — an *InputError or something worth a 500
	}
	g.finishLocked()
	audit.Activity(ctx, g.sink, audit.Event{Type: "setup.completed", UserID: userID, Login: in.Login, IP: ip})
	return userID, nil
}

// Middleware parks the app on Path while setup is pending: everything under
// APIPrefix (except the gate's own two endpoints) and any non-page request
// answers 503 setup_required, GET/HEAD pages redirect 303 to Path, and Path
// plus Config.Allow pass. Once setup is done this is a plain pass-through
// with no DB query — Done() is forever. If Needed cannot be consulted the
// request goes through: an app whose database is unreachable fails on its
// own terms rather than behind a gate that knows nothing.
func (g *Gate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.finished.Load() {
			next.ServeHTTP(w, r)
			return
		}
		pending, err := g.Pending(r.Context())
		if err != nil || !pending {
			next.ServeHTTP(w, r)
			return
		}
		p := r.URL.Path
		if p == g.path || p == g.statusP || p == g.completeP || hasAnyPrefix(g.allow, p) {
			next.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(p, g.apiPrefix) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			http.Redirect(w, r, g.path, http.StatusSeeOther)
			return
		}
		jsonError(w, http.StatusServiceUnavailable, "setup_required")
	})
}

func hasAnyPrefix(prefixes []string, p string) bool {
	for _, pre := range prefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// HandleStatus answers GET with {"setup_required": bool}. The setup page
// calls it to decide whether its form is still live.
func (g *Gate) HandleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		jsonError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	pending, err := g.Pending(r.Context())
	if err != nil {
		jsonError(w, http.StatusServiceUnavailable, "setup_status_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		SetupRequired bool `json:"setup_required"`
	}{pending})
}

// HandleComplete consumes POST {"code", "login", "password"} and creates the
// admin: 201 {"user_id"}, or a JSON error — 400 bad_json or the app's own
// InputError message, 403 bad_code (it never reveals whether setup is
// pending beyond what HandleStatus already says), 409 already_set_up when
// Create's transaction lost the race, 429 during the lockout, 404 once the
// gate closed and this endpoint no longer exists. The password stops in the
// request: it goes to Create and nowhere else — not a log line, event or error.
func (g *Gate) HandleComplete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		jsonError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if g.Done() { // once set up this endpoint no longer exists, even mounted
		jsonError(w, http.StatusNotFound, "not_found")
		return
	}
	var body struct {
		Code     string `json:"code"`
		Login    string `json:"login"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&body); err != nil {
		jsonError(w, http.StatusBadRequest, "bad_json")
		return
	}
	ip, _ := audit.RequestInfo(r, "") // the app owns proxy rules; here RemoteAddr is all there is
	userID, err := g.Complete(r.Context(), body.Code, Input{body.Login, body.Password}, ip)
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, struct {
			UserID string `json:"user_id"`
		}{userID})
	case errors.Is(err, ErrDone):
		jsonError(w, http.StatusConflict, "already_set_up")
	case errors.Is(err, ErrBadCode):
		jsonError(w, http.StatusForbidden, "bad_code")
	case errors.Is(err, ErrTooManyAttempts):
		jsonError(w, http.StatusTooManyRequests, "too_many_requests")
	default:
		var inErr *InputError
		if errors.As(err, &inErr) { // the app's message: its password rules are for users to read
			jsonError(w, http.StatusBadRequest, inErr.Reason)
			return
		}
		g.logf("setup: creating the first admin failed: %v", err) // never body.Password — not even masked
		jsonError(w, http.StatusInternalServerError, "setup_failed")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{code})
}
