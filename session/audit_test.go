package session_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sxntixgo/gokit/audit"
	"github.com/sxntixgo/gokit/session"
)

// fakeSink captures what the Manager records; when err is set every Record
// fails, to prove a broken trail cannot fail requests.
type fakeSink struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (s *fakeSink) Record(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, e)
	return nil
}

func (s *fakeSink) got() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Event(nil), s.events...)
}

// sig flattens everything an event must match exactly. Time is excluded on
// purpose: tests assert it is non-zero, not which nanosecond the clock said.
func sig(e audit.Event) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%d|%v",
		e.Type, e.UserID, e.Login, e.Method, e.SessionID,
		e.IP, e.UserAgent, e.Reason, e.Action, e.Target, e.Status, e.Detail)
}

// wantEvents compares got against wants position by position; each want
// spells out every field except Time, which must simply be set.
func wantEvents(t *testing.T, got []audit.Event, wants ...audit.Event) {
	t.Helper()
	if len(got) != len(wants) {
		t.Fatalf("recorded %d events, want %d:\n got %v\nwant %v", len(got), len(wants), sigs(got), sigs(wants))
	}
	for i := range got {
		if got[i].Time.IsZero() {
			t.Errorf("event %d (%s) has no timestamp", i, got[i].Type)
		}
		if g, w := sig(got[i]), sig(wants[i]); g != w {
			t.Errorf("event %d:\n got %s\nwant %s", i, g, w)
		}
	}
}

func sigs(events []audit.Event) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = sig(e)
	}
	return out
}

// assertNoToken fails if any string the sink saw contains a raw token — the
// trail may carry hash prefixes, never credentials.
func assertNoToken(t *testing.T, events []audit.Event, tokens ...string) {
	t.Helper()
	for i, e := range events {
		all := strings.Join([]string{e.Type, e.UserID, e.Login, e.Method, e.SessionID,
			e.IP, e.UserAgent, e.Reason, e.Action, e.Target, e.Route}, "\n") +
			" " + fmt.Sprint(e.Detail) + " " + e.Time.String()
		for _, tok := range tokens {
			if tok != "" && strings.Contains(all, tok) {
				t.Errorf("event %d leaks the raw token %q", i, tok)
			}
		}
	}
}

func TestManagerRecordsStartRotateEnd(t *testing.T) {
	sink := &fakeSink{}
	mgr, _, _ := newTestManager(func(cfg *session.Config) {
		cfg.Audit = sink
		cfg.AllowBearer = true
	})
	ctx := context.Background()

	token1, s1, err := mgr.Start(ctx, httptest.NewRecorder(), "u1", "laptop")
	if err != nil {
		t.Fatal(err)
	}

	req := cookieReq("session", token1)
	req.RemoteAddr = "203.0.113.9:4444"
	req.Header.Set("User-Agent", strings.Repeat("u", 300))
	token2, _, err := mgr.Rotate(ctx, httptest.NewRecorder(), req) // rotates s1 away
	if err != nil {
		t.Fatal(err)
	}

	if err := mgr.End(ctx, httptest.NewRecorder(), bearerReq(token2)); err != nil {
		t.Fatal(err) // and signs out through the bearer header
	}

	events := sink.got()
	wantEvents(t, events,
		// start: no request described it — only who signed in and which hash lives on.
		audit.Event{Type: audit.SessionStart, UserID: "u1", SessionID: s1.ID[:12]},
		// rotate: describes the presented (dying) session; IP lost its :port, UA capped at 256.
		audit.Event{Type: audit.SessionRotate, UserID: "u1", Method: "cookie",
			SessionID: s1.ID[:12], IP: "203.0.113.9", UserAgent: strings.Repeat("u", 256)},
		// signout: keyed by the hash prefix of what the bearer presented; no lookup ran, so no user id.
		audit.Event{Type: audit.SignOut, Method: "bearer", SessionID: session.HashToken(token2)[:12],
			IP: "192.0.2.1"}, // httptest's default RemoteAddr, port stripped
	)
	assertNoToken(t, events, token1, token2)
}

func TestManagerRecordsNothingWithoutASession(t *testing.T) {
	sink := &fakeSink{}
	mgr, _, _ := newTestManager(func(cfg *session.Config) { cfg.Audit = sink })
	ctx := context.Background()

	if _, err := mgr.Load(cookieReq("session", "junk")); err == nil {
		t.Fatal("junk cookie must not load")
	}
	unknown := strings.Repeat("A", 43) // well-formed base64url, never started
	if _, err := mgr.Load(cookieReq("session", unknown)); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("Load of an unknown token = %v, want ErrNotFound", err)
	}
	if err := mgr.End(ctx, httptest.NewRecorder(), cookieReq("session", "junk")); err != nil {
		t.Fatalf("End with a junk cookie: %v", err) // deletes nothing, but is not an error either
	}
	if got := sink.got(); len(got) != 0 {
		t.Errorf("failed lookups recorded %d events, want silence (apps own sign-in noise)", len(got))
	}
}

func TestManagerRecordsSessionExpired(t *testing.T) {
	sink := &fakeSink{}
	mgr, _, clk := newTestManager(func(cfg *session.Config) { cfg.Audit = sink })
	ctx := context.Background()

	token, s, err := mgr.Start(ctx, httptest.NewRecorder(), "ana", "phone")
	if err != nil {
		t.Fatal(err)
	}
	started := audit.Event{Type: audit.SessionStart, UserID: "ana", SessionID: s.ID[:12]}
	clk.set(t0.AddDate(0, 0, 40)) // past the idle window

	req := cookieReq("session", token)
	req.RemoteAddr = "203.0.113.9:1"
	if _, err := mgr.Load(req); !errors.Is(err, session.ErrExpired) {
		t.Fatalf("Load after expiry = %v, want ErrExpired", err)
	}

	wantEvents(t, sink.got(), started, audit.Event{
		Type: audit.SessionExpired, UserID: "ana", Method: "cookie",
		SessionID: s.ID[:12], IP: "203.0.113.9", Reason: "expired",
	})

	if _, err := mgr.Load(req); !errors.Is(err, session.ErrNotFound) { // row deleted on the spot
		t.Fatalf("second Load = %v, want ErrNotFound", err)
	}
	wantEvents(t, sink.got(), started, audit.Event{ // still one expired event: no spam per retry
		Type: audit.SessionExpired, UserID: "ana", Method: "cookie",
		SessionID: s.ID[:12], IP: "203.0.113.9", Reason: "expired",
	})
	assertNoToken(t, sink.got(), token)
}

func TestManagerRecordsSignOutAll(t *testing.T) {
	sink := &fakeSink{}
	mgr, _, _ := newTestManager(func(cfg *session.Config) { cfg.Audit = sink })
	ctx := context.Background()

	_, s0, err := mgr.Start(ctx, httptest.NewRecorder(), "u1", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	n, err := mgr.EndUser(ctx, "u1")
	if err != nil || n != 1 {
		t.Fatalf("EndUser = %d, %v; want 1 session killed", n, err)
	}
	// Even an empty sweep is a recorded decision (password resets happen).
	if _, err := mgr.EndUser(ctx, "u2"); err != nil {
		t.Fatal(err)
	}

	wantEvents(t, sink.got(),
		audit.Event{Type: audit.SessionStart, UserID: "u1", SessionID: s0.ID[:12]},
		audit.Event{Type: audit.SignOutAll, UserID: "u1"},
		audit.Event{Type: audit.SignOutAll, UserID: "u2"},
	)
}

func TestManagerAuditUsesClientIP(t *testing.T) {
	sink := &fakeSink{}
	mgr, _, _ := newTestManager(func(cfg *session.Config) {
		cfg.Audit = sink
		cfg.ClientIP = func(*http.Request) string { return "10.9.8.7" } // behind a proxy: RemoteAddr is the proxy's
	})
	ctx := context.Background()

	token, _, err := mgr.Start(ctx, httptest.NewRecorder(), "u1", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	req := cookieReq("session", token)
	req.RemoteAddr = "203.0.113.9:55" // must NOT end up in events
	if _, _, err := mgr.Rotate(ctx, httptest.NewRecorder(), req); err != nil {
		t.Fatal(err)
	}

	events := sink.got()
	wantEvents(t, events,
		audit.Event{Type: audit.SessionStart, UserID: "u1", SessionID: events[0].SessionID},
		audit.Event{Type: audit.SessionRotate, UserID: "u1", Method: "cookie",
			SessionID: events[1].SessionID, IP: "10.9.8.7"},
	)
}

func TestManagerBrokenSinkNeverFailsRequests(t *testing.T) {
	sink := &fakeSink{err: errors.New("database on fire")}
	mgr, _, clk := newTestManager(func(cfg *session.Config) { cfg.Audit = sink })
	ctx := context.Background()

	tokenA, _, err := mgr.Start(ctx, httptest.NewRecorder(), "u1", "laptop")
	if err != nil {
		t.Fatalf("Start with a broken sink: %v", err)
	}
	if _, _, err := mgr.Rotate(ctx, httptest.NewRecorder(), cookieReq("session", tokenA)); err != nil {
		t.Fatalf("Rotate with a broken sink: %v", err)
	}

	tokenB, _, err := mgr.Start(ctx, httptest.NewRecorder(), "u1", "phone")
	if err != nil {
		t.Fatalf("second Start: %v", err)
	}
	if err := mgr.End(ctx, httptest.NewRecorder(), cookieReq("session", tokenB)); err != nil {
		t.Fatalf("End with a broken sink: %v", err)
	}
	if _, err := mgr.EndUser(ctx, "u1"); err != nil {
		t.Fatalf("EndUser with a broken sink: %v", err)
	}

	clk.set(t0.AddDate(5, 0, 0))
	tokenC, _, err := mgr.Start(ctx, httptest.NewRecorder(), "u2", "tablet")
	if err != nil {
		t.Fatalf("Start after clock jump: %v", err)
	}
	clk.set(t0.AddDate(10, 0, 0))
	if _, err := mgr.Load(cookieReq("session", tokenC)); !errors.Is(err, session.ErrExpired) {
		t.Errorf("Load = %v, want ErrExpired alone — the sink must not leak into it", err)
	}
	assertNoToken(t, sink.got(), tokenA, tokenB, tokenC) // got is empty: failed records store nothing
	if got := sink.got(); len(got) != 0 {
		t.Errorf("failed records leaked into the sink: %v", sigs(got))
	}
}
