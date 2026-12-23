// Tests live in package session_test on purpose: they import
// gokit/session/sessiontest, which imports this package back — only external
// test packages may do that.
package session_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/session"
	"github.com/sxntixgo/gokit/session/sessiontest"
)

// -- in-memory Store -------------------------------------------------------

type memStore struct {
	mu    sync.Mutex
	rows  map[string]session.Session
	calls int64 // store accesses, to prove junk tokens never reach the store
}

func newMemStore() *memStore { return &memStore{rows: make(map[string]session.Session)} }

func (st *memStore) ops() int64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.calls
}

func clone(s session.Session) session.Session { // rows must not alias caller slices
	s.Data = bytes.Clone(s.Data)
	return s
}

var errTooLarge = errors.New("memstore: field over limit")

func (st *memStore) Create(_ context.Context, s session.Session) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.calls++
	if len(s.Device) > session.MaxDeviceLen || len(s.Data) > session.MaxDataLen {
		return errTooLarge
	}
	if _, dup := st.rows[s.ID]; dup {
		return fmt.Errorf("memstore: %s already exists", s.ID)
	}
	st.rows[s.ID] = clone(s)
	return nil
}

func (st *memStore) Get(_ context.Context, id string) (session.Session, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.calls++
	s, ok := st.rows[id]
	if !ok {
		return session.Session{}, session.ErrNotFound
	}
	return clone(s), nil
}

func (st *memStore) Touch(_ context.Context, id string, lastSeen, expiresAt time.Time) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.calls++
	s, ok := st.rows[id]
	if !ok {
		return session.ErrNotFound
	}
	s.LastSeen, s.ExpiresAt = lastSeen, expiresAt
	st.rows[id] = s
	return nil
}

func (st *memStore) SetData(_ context.Context, id string, data []byte) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.calls++
	if len(data) > session.MaxDataLen {
		return errTooLarge
	}
	s, ok := st.rows[id]
	if !ok {
		return session.ErrNotFound
	}
	s.Data = bytes.Clone(data)
	st.rows[id] = s
	return nil
}

func (st *memStore) Delete(_ context.Context, id string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.calls++
	delete(st.rows, id) // deleting the absent is not an error
	return nil
}

func (st *memStore) deleteIf(keep func(session.Session) bool) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.calls++
	var n int
	for sid, s := range st.rows {
		if keep(s) {
			delete(st.rows, sid)
			n++
		}
	}
	return n
}

func (st *memStore) DeleteUser(_ context.Context, userID string) (int, error) {
	return st.deleteIf(func(s session.Session) bool { return s.UserID == userID }), nil
}

func (st *memStore) DeleteUserExcept(_ context.Context, userID, keepID string) (int, error) {
	return st.deleteIf(func(s session.Session) bool { return s.UserID == userID && s.ID != keepID }), nil
}

func (st *memStore) DeleteExpired(_ context.Context, now time.Time) (int, error) {
	return st.deleteIf(func(s session.Session) bool { return !now.Before(s.ExpiresAt) }), nil
}

func (st *memStore) ListUser(_ context.Context, userID string) ([]session.Session, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.calls++
	var out []session.Session
	for _, s := range st.rows {
		if s.UserID == userID {
			out = append(out, clone(s))
		}
	}
	return out, nil
}

// TestConformanceMemStore runs the same suite apps run against their real
// databases; it also pins the Store semantics (limits, ErrNotFound, <= sweep).
func TestConformanceMemStore(t *testing.T) {
	sessiontest.Conformance(t, func() session.Store { return newMemStore() })
}

// -- Manager ---------------------------------------------------------------

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

var t0 = time.Date(2035, 6, 1, 12, 0, 0, 0, time.UTC)

func newTestManager(mut func(*session.Config)) (*session.Manager, *memStore, *clock) {
	st, clk := newMemStore(), &clock{t: t0}
	cfg := session.Config{Store: st, Now: clk.now}
	if mut != nil {
		mut(&cfg)
	}
	return session.New(cfg), st, clk
}

func headerReq(v string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", v)
	return r
}

func bearerReq(token string) *http.Request { return headerReq("Bearer " + token) }

func cookieReq(name, value string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: name, Value: value})
	return r
}

// setCookieHeader returns the single Set-Cookie header a recorder emitted.
func setCookieHeader(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	hs := rec.Result().Header.Values("Set-Cookie")
	if len(hs) != 1 {
		t.Fatalf("response carries %d Set-Cookie headers, want exactly 1", len(hs))
	}
	return hs[0]
}

// clearedCookie parses the recorder's lone Set-Cookie and fails unless it is
// a deletion instruction: empty value, matching path/flags, expired.
func clearedCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	h := setCookieHeader(t, rec)
	res, err := http.ReadResponse(bufio.NewReader(strings.NewReader(
		"HTTP/1.1 200 OK\r\nSet-Cookie: "+h+"\r\n\r\n")), nil)
	if err != nil { // h came from a recorder, so this can only fail on junk we built
		t.Fatal(err)
	}
	cs := res.Cookies()
	if len(cs) != 1 {
		t.Fatalf("%q does not parse to exactly one cookie", h)
	}
	c := cs[0]
	if c.Value != "" || c.Path != "/" || !c.HttpOnly {
		t.Fatalf("%q is not a clearing cookie for Path=/", h)
	}
	if !strings.Contains(h, "Max-Age=") || c.MaxAge > 0 { // the attribute must be present and non-positive...
		t.Fatalf("%q does not expire the cookie: Max-Age=%d", h, c.MaxAge)
	}
	if c.Expires.IsZero() || !c.Expires.Before(time.Now()) { // ...and the epoch-Expires belt as well
		t.Fatalf("%q does not expire the cookie: Expires=%v", h, c.Expires)
	}
	return c
}

func TestHashToken(t *testing.T) {
	const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" // sha256("abc")
	if got := session.HashToken("abc"); got != abc {
		t.Errorf("HashToken: got %q, want the hex SHA-256", got)
	}
	if len(session.HashToken(strings.Repeat("x", 43))) != 64 {
		t.Error("a token hash must always be 64 hex chars")
	}
}

func TestStartSetsCookieAndStoresHash(t *testing.T) {
	m, st, _ := newTestManager(func(c *session.Config) { c.Secure = true })
	ctx := context.Background()
	rec := httptest.NewRecorder()
	token, s, err := m.Start(ctx, rec, "user-1", "Pixel 9")
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 43 || strings.ContainsAny(token, "+/=") {
		t.Errorf("token: got %q (%d chars), want 43 base64url chars (32 random bytes)", token, len(token))
	}
	if s.ID != session.HashToken(token) {
		t.Errorf("the store key must be the hash of the token: %q vs %q", s.ID, session.HashToken(token))
	}
	if s.UserID != "user-1" || s.Device != "Pixel 9" || len(s.Data) != 0 {
		t.Errorf("session fields wrong: %+v", s)
	}
	if !s.CreatedAt.Equal(t0) || !s.LastSeen.Equal(t0) || !s.ExpiresAt.Equal(t0.Add(30*24*time.Hour)) {
		t.Errorf("times wrong: %+v", s)
	}
	stored, err := st.Get(ctx, s.ID)
	if err != nil {
		t.Fatalf("the row is not in the store: %v", err)
	}
	if stored.UserID != "user-1" || !stored.ExpiresAt.Equal(s.ExpiresAt) {
		t.Errorf("stored row %+v differs from what Start returned", stored)
	}

	h := setCookieHeader(t, rec) // the defaults: name, path, flags, Max-Age = IdleTTL
	for _, want := range []string{"session=" + token, "Path=/", "Max-Age=2592000", "Secure", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(h, want) {
			t.Errorf("cookie header %q lacks %q", h, want)
		}
	}

	// A configured manager carries its own name/path/policy.
	m2, _, _ := newTestManager(func(c *session.Config) {
		c.CookieName, c.CookiePath, c.SameSite = "auth", "/app", http.SameSiteStrictMode
	})
	rec2 := httptest.NewRecorder()
	tok2, _, err := m2.Start(ctx, rec2, "u", "")
	if err != nil {
		t.Fatal(err)
	}
	h2 := setCookieHeader(t, rec2)
	for _, want := range []string{"auth=" + tok2, "Path=/app", "SameSite=Strict"} {
		if !strings.Contains(h2, want) {
			t.Errorf("configured cookie header %q lacks %q", h2, want)
		}
	}
	if strings.Contains(h2, "Secure") {
		t.Error("Secure must follow Config.Secure, and this manager left it false")
	}
}

func TestLoadSlidesWithinTouchThrottle(t *testing.T) {
	m, st, clk := newTestManager(nil)
	ctx := context.Background()
	rec := httptest.NewRecorder()
	token, _, err := m.Start(ctx, rec, "user-1", "laptop")
	if err != nil {
		t.Fatal(err)
	}

	s, err := m.Load(cookieReq("session", token)) // same instant as Start: far below TouchEvery
	if err != nil {
		t.Fatal(err)
	}
	if s.UserID != "user-1" || !s.LastSeen.Equal(t0) {
		t.Errorf("Load returned %+v, want the untouched row", s)
	}
	if stored, _ := st.Get(ctx, s.ID); !stored.LastSeen.Equal(t0) {
		t.Error("Load wrote LastSeen inside the TouchEvery window")
	}

	clk.set(t0.Add(2 * time.Hour)) // past TouchEvery: now it slides
	s, err = m.Load(cookieReq("session", token))
	if err != nil {
		t.Fatal(err)
	}
	wantExp := t0.Add(2*time.Hour + 30*24*time.Hour)
	if !s.LastSeen.Equal(t0.Add(2*time.Hour)) || !s.ExpiresAt.Equal(wantExp) {
		t.Errorf("slid values wrong: LastSeen=%v ExpiresAt=%v", s.LastSeen, s.ExpiresAt)
	}
	stored, err := st.Get(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.LastSeen.Equal(s.LastSeen) || !stored.ExpiresAt.Equal(wantExp) {
		t.Errorf("the store was not updated by the slide: %+v", stored)
	}
}

func TestIdleExpiryDeletesRow(t *testing.T) {
	m, st, clk := newTestManager(nil)
	ctx := context.Background()
	rec := httptest.NewRecorder()
	token, s, err := m.Start(ctx, rec, "user-1", "")
	if err != nil {
		t.Fatal(err)
	}
	clk.set(s.ExpiresAt) // reaching ExpiresAt exactly is already expired
	if _, err := m.Load(cookieReq("session", token)); !errors.Is(err, session.ErrExpired) {
		t.Errorf("at ExpiresAt: got %v, want ErrExpired", err)
	}
	if _, err := st.Get(ctx, s.ID); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("the expired row must be deleted by Load, still there: %v", err)
	}
}

func TestAbsoluteExpiryNeverExtended(t *testing.T) {
	m, st, clk := newTestManager(func(c *session.Config) {
		c.IdleTTL, c.AbsoluteTTL = 10*time.Hour, 25*time.Hour
	})
	ctx := context.Background()
	rec := httptest.NewRecorder()
	token, s, err := m.Start(ctx, rec, "user-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if !s.ExpiresAt.Equal(t0.Add(10 * time.Hour)) { // idle TTL is the tighter bound at first
		t.Errorf("initial ExpiresAt: got %v, want t0+10h", s.ExpiresAt)
	}

	clk.set(t0.Add(9 * time.Hour)) // a touch slides by the idle TTL (10h), still under the cap
	if _, err := m.Load(cookieReq("session", token)); err != nil {
		t.Fatal(err)
	}
	stored, err := st.Get(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.ExpiresAt.Equal(t0.Add(19 * time.Hour)) {
		t.Errorf("slid ExpiresAt: got %v, want t0+19h", stored.ExpiresAt)
	}

	clk.set(t0.Add(18 * time.Hour)) // a slide could now reach t0+28h...
	if _, err := m.Load(cookieReq("session", token)); err != nil {
		t.Fatal(err)
	}
	stored, err = st.Get(ctx, s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.ExpiresAt.Equal(t0.Add(25 * time.Hour)) { // ...but only up to t0+AbsoluteTTL
		t.Errorf("slid ExpiresAt: got %v, want the absolute cap t0+25h", stored.ExpiresAt)
	}

	clk.set(t0.Add(24 * time.Hour)) // alive one last hour on the capped row (idle alone would have expired it at 19h)
	if _, err := m.Load(cookieReq("session", token)); err != nil {
		t.Errorf("before the absolute cap: %v", err)
	}
	clk.set(t0.Add(25 * time.Hour))
	if _, err := m.Load(cookieReq("session", token)); !errors.Is(err, session.ErrExpired) {
		t.Errorf("at t0+AbsoluteTTL: got %v, want ErrExpired", err)
	}
	if _, err := st.Get(ctx, s.ID); !errors.Is(err, session.ErrNotFound) {
		t.Error("the absolutely-expired row must be deleted")
	}

	// IdleTTL beyond AbsoluteTTL: creation already clamps.
	m2, _, _ := newTestManager(func(c *session.Config) { c.IdleTTL, c.AbsoluteTTL = 30*24*time.Hour, 10*time.Hour })
	rec2 := httptest.NewRecorder()
	_, s2, err := m2.Start(ctx, rec2, "u", "")
	if err != nil {
		t.Fatal(err)
	}
	if !s2.ExpiresAt.Equal(t0.Add(10 * time.Hour)) {
		t.Errorf("Start must clamp to AbsoluteTTL: got %v", s2.ExpiresAt)
	}
}

func TestLoadRejectsMissingUnknownAndJunk(t *testing.T) {
	m, st, _ := newTestManager(nil)

	if _, err := m.Load(httptest.NewRequest("GET", "/", nil)); !errors.Is(err, session.ErrNoSession) {
		t.Errorf("no token at all: got %v, want ErrNoSession", err)
	}

	// Well-formed (43 canonical base64url chars = 32 zero bytes) but never
	// handed out: the store says so.
	if _, err := m.Load(cookieReq("session", strings.Repeat("A", 43))); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("unknown token: got %v, want ErrNotFound", err)
	}

	junk := []string{
		"", "x", "no spaces here!",
		strings.Repeat("A", 42),                             // one char short → 31 bytes
		base64.StdEncoding.EncodeToString(make([]byte, 32)), // padded std form: never a token we made
		strings.Repeat("A", 42) + "B",                       // non-canonical tail bits
		strings.Repeat("A", 40) + "+/=",                     // std alphabet and padding
	}
	for _, v := range junk {
		before := st.ops()
		if _, err := m.Load(cookieReq("session", v)); !errors.Is(err, session.ErrNoSession) {
			t.Errorf("junk cookie %q: got %v, want ErrNoSession", v, err)
		}
		if got := st.ops(); got != before {
			t.Errorf("junk cookie %q hit the store (%d → %d accesses)", v, before, got)
		}
	}
}

func TestBearerRules(t *testing.T) {
	mgr, st, _ := newTestManager(func(c *session.Config) { c.AllowBearer = true })
	ctx := context.Background()
	rec := httptest.NewRecorder()
	tokA, _, err := mgr.Start(ctx, rec, "user-a", "") // cookie path
	if err != nil {
		t.Fatal(err)
	}
	tokB, _, err := mgr.Start(ctx, rec, "user-b", "")
	if err != nil {
		t.Fatal(err)
	}

	closed, _, _ := newTestManager(nil) // AllowBearer off (the default)
	if s, err := closed.Load(bearerReq(tokB)); !errors.Is(err, session.ErrNoSession) || s.UserID != "" {
		t.Errorf("AllowBearer off must ignore the header: %+v %v", s, err)
	}

	s, err := mgr.Load(bearerReq(tokB)) // phone app: header only
	if err != nil || s.UserID != "user-b" {
		t.Errorf("bearer login: got %+v (%v), want user-b", s, err)
	}

	r := bearerReq(tokB) // cookie wins when both are present
	r.AddCookie(&http.Cookie{Name: "session", Value: tokA})
	if s, err := mgr.Load(r); err != nil || s.UserID != "user-a" {
		t.Errorf("cookie must outrank the header: got %+v (%v), want user-a", s, err)
	}

	r = bearerReq(tokB) // a junk cookie does not fall through to the header
	r.AddCookie(&http.Cookie{Name: "session", Value: "junk!!"})
	before := st.ops()
	if _, err := mgr.Load(r); !errors.Is(err, session.ErrNoSession) {
		t.Errorf("junk cookie + good bearer: got %v, want ErrNoSession", err)
	}
	if st.ops() != before {
		t.Error("the junk-cookie path must not consult the store")
	}

	for _, h := range []string{"bearer " + tokB, "BEARER " + tokB} { // scheme case per RFC 7235
		if s, err := mgr.Load(headerReq(h)); err != nil || s.UserID != "user-b" {
			t.Errorf("scheme %q: got %+v (%v), want user-b", h, s, err)
		}
	}
	for _, h := range []string{"Basic " + tokB, "Token " + tokB, "Bearer", "Bearer" + tokB} {
		if _, err := mgr.Load(headerReq(h)); !errors.Is(err, session.ErrNoSession) {
			t.Errorf("header %q: got %v, want ErrNoSession", h, err)
		}
	}
}

func TestRotateKeepsUserDeviceData(t *testing.T) {
	m, st, clk := newTestManager(nil)
	ctx := context.Background()
	rec := httptest.NewRecorder()
	oldTok, old, err := m.Start(ctx, rec, "user-1", "Pixel 9")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetData(ctx, old.ID, []byte("pending-flow")); err != nil { // app stores a blob out of band
		t.Fatal(err)
	}

	clk.set(t0.Add(time.Hour))
	rec2 := httptest.NewRecorder()
	newTok, s, err := m.Rotate(ctx, rec2, cookieReq("session", oldTok))
	if err != nil {
		t.Fatal(err)
	}
	if newTok == oldTok || len(newTok) != 43 {
		t.Errorf("Rotate must mint a fresh token: %q → %q", oldTok, newTok)
	}
	if s.UserID != "user-1" || s.Device != "Pixel 9" || string(s.Data) != "pending-flow" {
		t.Errorf("carried-over fields wrong: %+v", s)
	}
	if !s.CreatedAt.Equal(t0) || !s.ExpiresAt.Equal(t0.Add(time.Hour+30*24*time.Hour)) {
		t.Errorf("the replacement keeps CreatedAt (absolute lifetime) and slides the idle expiry: %+v", s)
	}
	if got, err := st.Get(ctx, s.ID); err != nil || string(got.Data) != "pending-flow" {
		t.Errorf("new row wrong (%+v): %v", got, err)
	}
	if _, err := st.Get(ctx, old.ID); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("old row must be deleted: %v", err)
	}
	h := setCookieHeader(t, rec2)
	if !strings.Contains(h, "session="+newTok) || !strings.Contains(h, "Max-Age=2592000") {
		t.Errorf("Rotate cookie wrong: %q", h)
	}

	// The old token is dead, the new one signs in normally.
	if _, err := m.Load(cookieReq("session", oldTok)); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("old token still resolves: %v", err)
	}
	if s2, err := m.Load(cookieReq("session", newTok)); err != nil || s2.ID != s.ID {
		t.Errorf("new token does not resolve: %+v (%v)", s2, err)
	}

	rec3 := httptest.NewRecorder()
	if _, _, err := m.Rotate(ctx, rec3, httptest.NewRequest("GET", "/", nil)); !errors.Is(err, session.ErrNoSession) {
		t.Errorf("Rotate without a session: got %v, want ErrNoSession", err)
	}
	if hv := rec3.Result().Header.Get("Set-Cookie"); hv != "" {
		t.Errorf("a failed Rotate must not touch the cookie: %q", hv)
	}
}

func TestEndClearsAndDeletes(t *testing.T) {
	mgr, st, _ := newTestManager(func(c *session.Config) { c.AllowBearer = true })
	ctx := context.Background()

	rec := httptest.NewRecorder()
	tok, s, err := mgr.Start(ctx, rec, "user-1", "") // cookie session
	if err != nil {
		t.Fatal(err)
	}
	recEnd := httptest.NewRecorder()
	if err := mgr.End(ctx, recEnd, cookieReq("session", tok)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, s.ID); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("the row must be gone: %v", err)
	}
	clearedCookie(t, recEnd)                                                                // row gone: the browser must be told to drop its cookie too
	if err := mgr.End(ctx, httptest.NewRecorder(), cookieReq("session", tok)); err != nil { // already gone
		t.Errorf("logging out twice must be quiet: %v", err)
	}

	rec = httptest.NewRecorder()
	bearerTok, bs, err := mgr.Start(ctx, rec, "user-2", "")
	if err != nil {
		t.Fatal(err)
	}
	recEnd = httptest.NewRecorder()
	if err := mgr.End(ctx, recEnd, bearerReq(bearerTok)); err != nil { // phone app logout
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, bs.ID); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("bearer row must be gone: %v", err)
	}
	if hv := recEnd.Result().Header.Get("Set-Cookie"); hv != "" {
		t.Errorf("no cookie was in play, none may be sent: %q", hv)
	}

	recEnd = httptest.NewRecorder() // nothing at all is not an error
	if err := mgr.End(ctx, recEnd, httptest.NewRequest("GET", "/", nil)); err != nil || recEnd.Result().Header.Get("Set-Cookie") != "" {
		t.Errorf("empty End: %v / cookie %q", err, recEnd.Result().Header.Get("Set-Cookie"))
	}

	before := st.ops() // junk cookie: drop it client-side without store access
	recEnd = httptest.NewRecorder()
	if err := mgr.End(ctx, recEnd, cookieReq("session", "junk!!")); err != nil {
		t.Errorf("End on junk: %v", err)
	}
	if st.ops() != before {
		t.Error("junk token must not reach the store even on End")
	}
	if hv := recEnd.Result().Header.Get("Set-Cookie"); hv == "" || !strings.Contains(hv, "session=;") {
		t.Errorf("a junk cookie should still be cleared client-side: %q", hv)
	} else {
		clearedCookie(t, recEnd)
	}
}

func TestEndUserEverywhere(t *testing.T) {
	mgr, st, _ := newTestManager(nil)
	ctx := context.Background()
	rec := httptest.NewRecorder()
	for _, u := range []string{"user-1", "user-1", "user-2"} {
		if _, _, err := mgr.Start(ctx, rec, u, ""); err != nil {
			t.Fatal(err)
		}
	}
	n, err := mgr.EndUser(ctx, "user-1")
	if err != nil || n != 2 {
		t.Fatalf("EndUser = %d, %v; want 2", n, err)
	}
	left, _ := st.ListUser(ctx, "user-1")
	if len(left) != 0 {
		t.Errorf("sessions survived EndUser: %+v", left)
	}
	if other, _ := st.ListUser(ctx, "user-2"); len(other) != 1 {
		t.Errorf("another user lost sessions: %+v", other)
	}
}

func TestMiddlewareNeverRejects(t *testing.T) {
	mgr, _, _ := newTestManager(nil)
	rec := httptest.NewRecorder()
	tok, want, err := mgr.Start(context.Background(), rec, "user-1", "laptop")
	if err != nil {
		t.Fatal(err)
	}

	var got session.Session
	var ok bool
	h := mgr.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok = session.FromContext(r.Context())
		w.WriteHeader(http.StatusTeapot)
	}))

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, cookieReq("session", tok))
	if !ok || got.UserID != "user-1" || got.ID != want.ID {
		t.Errorf("valid session missing from context: %+v ok=%v", got, ok)
	}

	ok = true // reset before the junk pass; a stale true would fail silently
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, cookieReq("session", "junk!!")) // handler still runs, unauthenticated
	if rec.Code != http.StatusTeapot {
		t.Errorf("middleware rejected a bad request (code %d); it must pass through", rec.Code)
	}
	if ok {
		t.Error("FromContext lied about a junk cookie")
	}
	if _, found := session.FromContext(context.Background()); found {
		t.Error("FromContext on a bare context must be false")
	}
}

func TestConcurrentLoad(t *testing.T) {
	m, _, clk := newTestManager(nil)
	rec := httptest.NewRecorder()
	token, _, err := m.Start(context.Background(), rec, "user-1", "")
	if err != nil {
		t.Fatal(err)
	}
	clk.set(t0.Add(24 * time.Hour)) // force the sliding (Touch) path under contention

	const n = 64
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s, err := m.Load(cookieReq("session", token))
			if err != nil {
				errs <- err
				return
			}
			if s.UserID != "user-1" {
				errs <- fmt.Errorf("wrong user: %+v", s)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestRotateNeverExtendsAbsoluteLifetime(t *testing.T) {
	m, _, clk := newTestManager(nil)
	ctx := context.Background()
	tok, _, err := m.Start(ctx, httptest.NewRecorder(), "user-1", "")
	if err != nil {
		t.Fatal(err)
	}
	// Rotate every 20 days: idle expiry never hits, but the 90-day cap must.
	for day := 20; day <= 80; day += 20 {
		clk.set(t0.Add(time.Duration(day) * 24 * time.Hour))
		var s session.Session
		tok, s, err = m.Rotate(ctx, httptest.NewRecorder(), cookieReq("session", tok))
		if err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
		if !s.CreatedAt.Equal(t0) || s.ExpiresAt.After(t0.Add(90*24*time.Hour)) {
			t.Fatalf("day %d: rotation extended the session: %+v", day, s)
		}
	}
	clk.set(t0.Add(90*24*time.Hour + time.Second))
	if _, err := m.Load(cookieReq("session", tok)); !errors.Is(err, session.ErrExpired) {
		t.Fatalf("after 90 days a rotated session must be expired, got %v", err)
	}
}
