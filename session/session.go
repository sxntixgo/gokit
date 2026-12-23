// Package session keeps server-side sign-in sessions: the browser (or phone
// app) holds a random token; the session itself is a row in the app's own
// database, reached through the Store interface. The token travels in an
// HttpOnly cookie or — with Config.AllowBearer — in an Authorization: Bearer
// header, and is only ever stored as its SHA-256 hash, so a stolen database
// leaks no usable credentials.
//
// A session expires two ways: after IdleTTL without a Load (sliding), and at
// AbsoluteTTL from CreatedAt (never extended). Load refreshes both within
// those bounds at most once per TouchEvery, so a busy page does not hammer
// the store. Expired rows found by Load are deleted on the spot; apps sweep
// the rest with Store.DeleteExpired (see README for an hourly loop).
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/sxntixgo/gokit/audit"
)

// Field limits a Store must reject; see Store.Create and Store.SetData.
const (
	MaxDeviceLen = 128
	MaxDataLen   = 4 << 10 // 4 KiB
)

var (
	// ErrNotFound is returned by Store methods for an unknown session id.
	ErrNotFound error = errors.New("session: no such session")
	// ErrExpired is returned by Load and Rotate for a row past its expiry.
	ErrExpired error = errors.New("session: expired")
	// ErrNoSession is returned by Load when the request carries no usable
	// token: missing, malformed, or (with AllowBearer off) bearer-only.
	ErrNoSession error = errors.New("session: no session in this request")
)

// Session is one sign-in on one device. ID is HashToken of the client's
// token — the token itself is never stored. Device is a free-text label
// (User-Agent summary or app-provided name), at most MaxDeviceLen chars.
// Data is a small app-owned blob (e.g. a pending OIDC flow) of at most
// MaxDataLen bytes, nil for none.
type Session struct {
	ID        string
	UserID    string
	Device    string
	Data      []byte
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
}

// Store persists sessions; implement it over any database (session/sqlstore
// covers database/sql) and run sessiontest.Conformance against your
// implementation. Rows live until deleted: Load removes the ones it finds
// expired, DeleteExpired sweeps the rest. A missing id yields an error
// matching ErrNotFound, except Delete, which succeeds quietly.
type Store interface {
	Create(ctx context.Context, s Session) error
	Get(ctx context.Context, id string) (Session, error)
	Touch(ctx context.Context, id string, lastSeen, expiresAt time.Time) error
	SetData(ctx context.Context, id string, data []byte) error
	Delete(ctx context.Context, id string) error
	DeleteUser(ctx context.Context, userID string) (int, error) // sign out everywhere
	DeleteUserExcept(ctx context.Context, userID, keepID string) (int, error)
	DeleteExpired(ctx context.Context, now time.Time) (int, error)
	ListUser(ctx context.Context, userID string) ([]Session, error) // for a "your devices" page
}

// Config configures New; the zero value is valid and uses every default.
type Config struct {
	Store       Store            // required
	CookieName  string           // default "session"
	CookiePath  string           // default "/"
	Secure      bool             // set when the app only serves HTTPS (prod)
	SameSite    http.SameSite    // default http.SameSiteLaxMode
	IdleTTL     time.Duration    // default 30 days; sliding on Load
	AbsoluteTTL time.Duration    // default 90 days from CreatedAt; never extended
	TouchEvery  time.Duration    // default 1h: write LastSeen/ExpiresAt at most this often
	AllowBearer bool             // also read "Authorization: Bearer <token>" (phone apps); cookie wins if both
	Now         func() time.Time // tests; default time.Now

	// Audit receives one event per session lifecycle step (start, rotate,
	// sign-out, expiry) tagged with the session hash's first 12 chars — never
	// a token. nil records nothing; a failing sink is logged by the audit
	// package and never fails a request. Apps record sign-in events
	// themselves: only they know what was typed and whether it passed.
	Audit audit.Sink
	// ClientIP answers "which IP made this request?" for the trail, behind
	// proxies (e.g. from X-Forwarded-For after trusted-proxy checks).
	// nil = the host part of RemoteAddr.
	ClientIP func(*http.Request) string
}

// Manager wires a Store to cookies and bearer tokens. Safe for concurrent
// use once built.
type Manager struct {
	cfg Config
}

// New returns a Manager with defaults filled in: cookie "session" on Path
// "/", SameSite=Lax, IdleTTL 30 days, AbsoluteTTL 90 days, TouchEvery 1h.
func New(cfg Config) *Manager {
	if cfg.CookieName == "" {
		cfg.CookieName = "session"
	}
	if cfg.CookiePath == "" {
		cfg.CookiePath = "/"
	}
	if cfg.SameSite == 0 { // zero means unset: every real mode is >= 1 (SameSiteDefaultMode is 1, not 0)
		cfg.SameSite = http.SameSiteLaxMode
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = 30 * 24 * time.Hour
	}
	if cfg.AbsoluteTTL <= 0 {
		cfg.AbsoluteTTL = 90 * 24 * time.Hour
	}
	if cfg.TouchEvery <= 0 {
		cfg.TouchEvery = time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Manager{cfg: cfg}
}

// HashToken is what a Store sees as Session.ID: hex of the SHA-256 of the
// token. Lookup by this hash is the only comparison performed — tokens are
// never stored or compared as strings.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// newToken returns 32 crypto-random bytes as 43 base64url characters: safe
// verbatim in a cookie value or a bearer header.
func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session: reading randomness: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// wellFormedToken reports whether v could be a token newToken produced: 43
// canonical base64url characters. Anything else is junk the browser invented,
// and must never reach the store (nor collide with a real hash).
func wellFormedToken(v string) bool {
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(b) == v // reject non-canonical encodings
}

// tokenMethod names how a request presented its session token, for
// Event.Method: "cookie" or "bearer".
func tokenMethod(fromCookie bool) string {
	if fromCookie {
		return "cookie"
	}
	return "bearer"
}

// shortID is the audit.Event.SessionID form of a stored session hash: enough
// to correlate events, far short of mattering to an attacker (the full value
// is a SHA-256 digest and never leaves here anyway).
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// record decorates an event with the request's IP and User-Agent (through
// Config.ClientIP when set) and hands it to Config.Audit. A nil r means the
// action had no request behind it (Start, EndUser). Errors never come back:
// audit.Activity logs them.
func (m *Manager) record(ctx context.Context, r *http.Request, e audit.Event) {
	if m.cfg.Audit == nil {
		return
	}
	if r != nil {
		var ip string
		if m.cfg.ClientIP != nil {
			ip = m.cfg.ClientIP(r)
		}
		e.IP, e.UserAgent = audit.RequestInfo(r, ip)
	}
	audit.Activity(ctx, m.cfg.Audit, e)
}

// expiry is the next ExpiresAt for a session created at createdAt, seen at
// now: IdleTTL ahead, never past AbsoluteTTL from creation.
func (m *Manager) expiry(createdAt, now time.Time) time.Time {
	exp := now.Add(m.cfg.IdleTTL)
	if abs := createdAt.Add(m.cfg.AbsoluteTTL); abs.Before(exp) {
		return abs
	}
	return exp
}

// token picks the request's client token: the cookie first (even a junky one
// — it outranks the header), then Authorization: Bearer when AllowBearer.
func (m *Manager) token(r *http.Request) (value string, fromCookie bool) {
	if c, err := r.Cookie(m.cfg.CookieName); err == nil {
		return c.Value, true
	}
	if m.cfg.AllowBearer {
		if h := r.Header.Get("Authorization"); len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
			return strings.TrimSpace(h[7:]), false
		}
	}
	return "", false
}

// cookie builds the Set-Cookie value Start/Rotate send; clear is the matching
// deletion (same attributes or browsers keep the old one).
func (m *Manager) cookie(value string, maxAge time.Duration) *http.Cookie {
	return &http.Cookie{
		Name:     m.cfg.CookieName,
		Value:    value,
		Path:     m.cfg.CookiePath,
		MaxAge:   int(maxAge.Seconds()),
		HttpOnly: true,
		Secure:   m.cfg.Secure,
		SameSite: m.cfg.SameSite,
	}
}

func (m *Manager) clearCookie() *http.Cookie {
	c := m.cookie("", 0)
	c.MaxAge = -1 // the deletion marker: with Path/Secure/SameSite matching, browsers drop it
	c.Expires = time.Unix(0, 0).UTC()
	return c
}

// Start signs userID in on the named device: a fresh 32-byte token, a store
// row (CreatedAt and LastSeen are now), and the Set-Cookie header. The token
// is returned once and never again — the store only holds its hash. Pass it
// to a phone app directly instead of relying on the cookie. Records a
// SessionStart event when Config.Audit is set.
func (m *Manager) Start(ctx context.Context, w http.ResponseWriter, userID, device string) (string, Session, error) {
	token, err := newToken()
	if err != nil {
		return "", Session{}, err
	}
	now := m.cfg.Now()
	s := Session{ID: HashToken(token), UserID: userID, Device: device, CreatedAt: now, LastSeen: now}
	s.ExpiresAt = m.expiry(now, now)
	if err := m.cfg.Store.Create(ctx, s); err != nil {
		return "", Session{}, fmt.Errorf("session: creating session: %w", err)
	}
	http.SetCookie(w, m.cookie(token, m.cfg.IdleTTL))
	m.record(ctx, nil, audit.Event{Type: audit.SessionStart, UserID: userID, SessionID: shortID(s.ID)})
	return token, s, nil
}

// Load resolves the request's cookie (or bearer, if AllowBearer) to its
// session: ErrNoSession for a missing or malformed token (the store is never
// consulted), ErrNotFound for an unknown one, ErrExpired for an expired row —
// which is deleted on the spot. Valid sessions slide their expiry forward per
// TouchEvery; Rotate and End accept the same requests Load does. A row found
// expired is recorded as SessionExpired before ErrExpired comes back.
func (m *Manager) Load(r *http.Request) (Session, error) {
	token, fromCookie := m.token(r)
	if !wellFormedToken(token) {
		return Session{}, ErrNoSession
	}
	s, err := m.cfg.Store.Get(r.Context(), HashToken(token))
	if err != nil {
		return Session{}, err // an unknown token yields ErrNotFound
	}
	now := m.cfg.Now()
	// A row is dead past ExpiresAt, and independently past AbsoluteTTL even
	// if a stale (or hand-written) row says otherwise.
	if !now.Before(s.ExpiresAt) || !now.Before(s.CreatedAt.Add(m.cfg.AbsoluteTTL)) {
		_ = m.cfg.Store.Delete(r.Context(), s.ID) // best effort; the sweep catches misses
		m.record(r.Context(), r, audit.Event{Type: audit.SessionExpired, UserID: s.UserID,
			Method: tokenMethod(fromCookie), SessionID: shortID(s.ID), Reason: "expired"})
		return Session{}, fmt.Errorf("%w: session %s ended at %s", ErrExpired, s.ID, s.ExpiresAt.Format(time.RFC3339))
	}
	if now.Sub(s.LastSeen) >= m.cfg.TouchEvery {
		lastSeen, expiresAt := now, m.expiry(s.CreatedAt, now)
		err = m.cfg.Store.Touch(r.Context(), s.ID, lastSeen, expiresAt)
		if err != nil && !errors.Is(err, ErrNotFound) { // deleted mid-request: still signed in this once
			return Session{}, fmt.Errorf("session: touching session: %w", err)
		}
		s.LastSeen, s.ExpiresAt = lastSeen, expiresAt
	}
	return s, nil
}

// Rotate replaces the request's token with a new one, keeping user, device
// and data; call it after any privilege change so the pre-change token dies.
// The replacement row starts fresh (CreatedAt is now). Errors like Load when
// there is no valid session; on success the old row is gone and w carries the
// new cookie.
func (m *Manager) Rotate(ctx context.Context, w http.ResponseWriter, r *http.Request) (string, Session, error) {
	old, err := m.Load(r)
	if err != nil {
		return "", Session{}, err
	}
	token, err := newToken()
	if err != nil {
		return "", Session{}, err
	}
	now := m.cfg.Now()
	// CreatedAt carries over: rotating must never extend the absolute lifetime (AbsoluteTTL).
	s := Session{ID: HashToken(token), UserID: old.UserID, Device: old.Device, Data: old.Data, CreatedAt: old.CreatedAt, LastSeen: now}
	s.ExpiresAt = m.expiry(old.CreatedAt, now)
	if err := m.cfg.Store.Create(ctx, s); err != nil {
		return "", Session{}, fmt.Errorf("session: creating replacement session: %w", err)
	}
	if err := m.cfg.Store.Delete(ctx, old.ID); err != nil { // the new row outlives this failure; both sweep away
		return "", Session{}, fmt.Errorf("session: deleting rotated session: %w", err)
	}
	http.SetCookie(w, m.cookie(token, m.cfg.IdleTTL))
	_, fromCookie := m.token(r)
	m.record(ctx, r, audit.Event{Type: audit.SessionRotate, UserID: old.UserID,
		Method: tokenMethod(fromCookie), SessionID: shortID(old.ID)})
	return token, s, nil
}

// End signs the request's session out: deletes its row and clears the cookie.
// A request without a usable session is not an error (End on a dead session
// is how logout usually looks); a malformed token never reaches the store.
func (m *Manager) End(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	token, fromCookie := m.token(r)
	var err error
	if wellFormedToken(token) {
		id := HashToken(token)
		err = m.cfg.Store.Delete(ctx, id)
		if err == nil { // junk tokens stay unrecorded; a real one is a sign-out even if its row was already gone
			m.record(ctx, r, audit.Event{Type: audit.SignOut, Method: tokenMethod(fromCookie), SessionID: shortID(id)})
		}
	}
	if fromCookie { // always drop the cookie, even when the delete failed
		http.SetCookie(w, m.clearCookie())
	}
	return err
}

// EndUser signs userID out everywhere (password reset, compromised account)
// and reports how many sessions died.
func (m *Manager) EndUser(ctx context.Context, userID string) (int, error) {
	n, err := m.cfg.Store.DeleteUser(ctx, userID)
	if err == nil { // worth a trail entry even when n is 0: the decision happened
		m.record(ctx, nil, audit.Event{Type: audit.SignOutAll, UserID: userID})
	}
	return n, err
}

// ctxKey tags a Manager's session in a request context.
type ctxKey struct{}

// Middleware puts the request's session in its context when one is valid and
// always calls next — deciding what an anonymous visitor may see is handler
// policy, read it with FromContext.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s, err := m.Load(r); err == nil {
			r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, s))
		}
		next.ServeHTTP(w, r)
	})
}

// FromContext returns the session Middleware stored in ctx, if any.
func FromContext(ctx context.Context) (Session, bool) {
	s, ok := ctx.Value(ctxKey{}).(Session)
	return s, ok
}
