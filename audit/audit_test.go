package audit_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/audit"
)

// -- fake sink ---------------------------------------------------------------

type fakeSink struct {
	mu     sync.Mutex
	events []audit.Event
	err    error // when set, Record returns it instead of storing
}

func (f *fakeSink) Record(ctx context.Context, e audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, e)
	return nil
}

func (f *fakeSink) got() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]audit.Event(nil), f.events...)
}

// -- RequestInfo ---------------------------------------------------------------

func TestRequestInfoPrefersGivenIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.RemoteAddr = "203.0.113.9:54321"
	r.Header.Set("User-Agent", "TestAgent/1.0")

	ip, ua := audit.RequestInfo(r, "198.51.100.7")
	if ip != "198.51.100.7" {
		t.Errorf("ip = %q, want the proxy-provided 198.51.100.7", ip)
	}
	if ua != "TestAgent/1.0" {
		t.Errorf("user agent = %q, want TestAgent/1.0", ua)
	}
}

func TestRequestInfoStripsPortFromRemoteAddr(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.RemoteAddr = "203.0.113.9:54321"

	ip, _ := audit.RequestInfo(r, "")
	if ip != "203.0.113.9" {
		t.Errorf("ip = %q, want 203.0.113.9 (port stripped)", ip)
	}

	r.RemoteAddr = "no-port-here" // bare address must survive untouched
	if ip, _ := audit.RequestInfo(r, ""); ip != "no-port-here" {
		t.Errorf("ip = %q, want no-port-here", ip)
	}
}

func TestRequestInfoTruncatesUserAgent(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("User-Agent", strings.Repeat("a", 400))
	if _, ua := audit.RequestInfo(r, ""); len(ua) != 256 {
		t.Errorf("user agent length = %d, want truncated to 256", len(ua))
	}
}

// -- Activity ------------------------------------------------------------------

func TestActivityFillsTypeAndTime(t *testing.T) {
	sink := &fakeSink{}
	audit.Activity(context.Background(), sink, audit.Event{UserID: "u1"})

	e := only(t, sink.got())
	if audit.ActivityType != "activity" {
		t.Fatalf("ActivityType constant = %q, want activity", audit.ActivityType)
	}
	if e.Type != audit.ActivityType {
		t.Errorf("type = %q, want activity", e.Type)
	}
	if d := time.Since(e.Time); d > time.Minute || d < -time.Minute {
		t.Errorf("time = %v, want roughly now", e.Time)
	}
}

func TestActivityKeepsExplicitType(t *testing.T) {
	sink := &fakeSink{}
	audit.Activity(context.Background(), sink, audit.Event{Type: audit.SignInOK})
	if got := only(t, sink.got()).Type; got != audit.SignInOK {
		t.Errorf("type = %q, want the caller's signin.ok", got)
	}
}

func TestActivityCapsOversizedFields(t *testing.T) {
	sink := &fakeSink{}
	detail := map[string]string{"dropped": strings.Repeat("v", 300)}
	for i := range 12 { // more than the 8-key cap
		detail[strings.Repeat("k", 3)+string(rune('a'+i))] = strings.Repeat("v", 300)
	}
	audit.Activity(context.Background(), sink, audit.Event{
		Login:     strings.Repeat("u", 400),
		UserAgent: strings.Repeat("a", 400),
		Detail:    detail,
	})

	e := only(t, sink.got())
	if len(e.Login) != 254 {
		t.Errorf("login length = %d, want capped at 254", len(e.Login))
	}
	if len(e.UserAgent) != 256 {
		t.Errorf("user agent length = %d, want truncated to 256", len(e.UserAgent))
	}
	if len(e.Detail) > 8 {
		t.Errorf("detail has %d keys, want at most 8", len(e.Detail))
	}
	for k, v := range e.Detail {
		if len(v) > 200 {
			t.Errorf("detail[%q] length = %d, want at most 200", k, len(v))
		}
	}
}

func TestActivityTruncationKeepsRunesIntact(t *testing.T) {
	sink := &fakeSink{}
	audit.Activity(context.Background(), sink, audit.Event{Login: strings.Repeat("é", 200)}) // 400 bytes, 200 runes
	if got := only(t, sink.got()).Login; !isValidUTF8(got) || len(got) > 254 {
		t.Errorf("login = %q, want valid UTF-8 of at most 254 bytes", got)
	}
}

func TestActivityDoesNotMutateCallerDetail(t *testing.T) {
	sink := &fakeSink{}
	detail := map[string]string{"a": strings.Repeat("v", 300)}
	audit.Activity(context.Background(), sink, audit.Event{Detail: detail})
	if len(detail["a"]) != 300 {
		t.Error("Activity truncated the caller's own Detail map")
	}
}

func TestActivitySwallowsSinkErrors(t *testing.T) {
	// Activity cannot return an error by design; what must hold is that a
	// broken sink neither panics nor propagates (Multi's pass-through of the
	// first error is covered by its own test).
	sink := &fakeSink{err: errors.New("db down")}
	audit.Activity(context.Background(), sink, audit.Event{UserID: "u"})
}

// -- NewSlog ---------------------------------------------------------------------

func TestNewSlogLevelsAndFields(t *testing.T) {
	var buf bytes.Buffer
	sink := audit.NewSlog(slog.New(slog.NewTextHandler(&buf, nil)))

	_ = sink.Record(context.Background(), audit.Event{Type: audit.SignInOK, UserID: "u1", Login: "ana"})
	if !strings.Contains(buf.String(), "level=INFO") || !strings.Contains(buf.String(), `user_id=u1`) {
		t.Errorf("signin.ok logged as:\n%s", buf.String())
	}

	buf.Reset()
	_ = sink.Record(context.Background(), audit.Event{Type: audit.SignInFailed, Login: "whoever", Reason: "bad_password"})
	out := buf.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, `type=signin.failed`) {
		t.Errorf("failed sign-in logged as:\n%s", out)
	}
	if !strings.Contains(out, "reason=bad_password") || !strings.Contains(out, "login=whoever") {
		t.Errorf("failure fields missing from:\n%s", out)
	}

	buf.Reset()
	_ = sink.Record(context.Background(), audit.Event{Type: audit.ActivityType, Status: 500, Action: "http.post", Target: "task:123"})
	out = buf.String()
	if !strings.Contains(out, "level=WARN") {
		t.Errorf("status 500 activity logged as:\n%s", out)
	}
	if !strings.Contains(out, "action=http.post") || !strings.Contains(out, `target=task:123`) {
		t.Errorf("activity fields missing from:\n%s", out)
	}

	buf.Reset()
	_ = sink.Record(context.Background(), audit.Event{Type: audit.SignInOK, Detail: map[string]string{"mfa": "totp"}})
	if !strings.Contains(buf.String(), "detail_mfa=totp") {
		t.Errorf("detail not logged:\n%s", buf.String())
	}
}

// -- Multi -----------------------------------------------------------------------

func TestMultiRecordsEverySinkAndReturnsFirstError(t *testing.T) {
	first, second := &errSink{n: errors.New("first")}, &fakeSink{}
	third := &errSink{n: errors.New("second")}
	sink := audit.Multi(first, second, third)

	err := sink.Record(context.Background(), audit.Event{Type: audit.SignInOK})
	if err == nil || err.Error() != "first" {
		t.Errorf("Record error = %v, want the first sink's error", err)
	}
	if got := second.got(); len(got) != 1 {
		t.Errorf("healthy middle sink stored %d events, want 1 — every sink must be reached", len(got))
	}

	if err := audit.Multi(&fakeSink{}, &fakeSink{}).Record(context.Background(), audit.Event{}); err != nil {
		t.Errorf("Multi of healthy sinks returned %v, want nil", err)
	}
}

type errSink struct{ n error }

func (e *errSink) Record(ctx context.Context, ev audit.Event) error { return e.n }

// -- helpers ---------------------------------------------------------------------

func only(t *testing.T, events []audit.Event) audit.Event {
	t.Helper()
	if len(events) != 1 {
		t.Fatalf("sink recorded %d events, want exactly 1", len(events))
	}
	return events[0]
}

func isValidUTF8(s string) bool {
	for _, r := range s {
		if r == '\uFFFD' {
			return false
		}
	}
	return true
}
