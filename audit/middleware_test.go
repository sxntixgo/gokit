package audit_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sxntixgo/gokit/audit"
)

func TestMiddlewareRecordsWritesByDefault(t *testing.T) {
	sink := &fakeSink{}
	h := audit.Middleware(audit.MiddlewareConfig{Sink: sink})(okHandler())

	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/things", nil))
	}
	events := sink.got()
	if len(events) != 4 {
		t.Fatalf("recorded %d events for POST/PUT/PATCH/DELETE, want 4", len(events))
	}
	wantActions := []string{"http.post", "http.put", "http.patch", "http.delete"}
	for i, e := range events {
		if e.Action != wantActions[i] {
			t.Errorf("event %d action = %q, want %q", i, e.Action, wantActions[i])
		}
	}

	sink2 := &fakeSink{}
	h2 := audit.Middleware(audit.MiddlewareConfig{Sink: sink2})(okHandler())
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		h2.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/things", nil))
	}
	if got := sink2.got(); len(got) != 0 {
		t.Errorf("read-only methods recorded %d events, want none", len(got))
	}
}

func TestMiddlewareMethodsOverride(t *testing.T) {
	sink := &fakeSink{}
	h := audit.Middleware(audit.MiddlewareConfig{Sink: sink, Methods: []string{"GET"}})(okHandler())
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/things", nil))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/things", nil))
	if got := sink.got(); len(got) != 1 || got[0].Action != "http.get" {
		t.Errorf("with Methods=[GET] recorded %d events, want exactly the GET one", len(got))
	}
}

func TestMiddlewareSkip(t *testing.T) {
	sink := &fakeSink{}
	h := audit.Middleware(audit.MiddlewareConfig{
		Sink: sink,
		Skip: func(r *http.Request) bool { return r.URL.Path == "/health" },
	})(okHandler())

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/health", nil))
	if got := sink.got(); len(got) != 0 {
		t.Errorf("/health recorded %d events, want none", len(got))
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/elsewhere", nil))
	if got := sink.got(); len(got) != 1 {
		t.Errorf("non-skipped path recorded %d events, want 1", len(got))
	}
}

func TestMiddlewareUsesServeMuxPattern(t *testing.T) {
	sink := &fakeSink{}
	mux := http.NewServeMux()
	// like any middleware-inside-route wiring: the audit middleware runs
	// after matching, so r.Pattern is already the matched pattern.
	mux.Handle("POST /order/{id}/cancel", audit.Middleware(audit.MiddlewareConfig{Sink: sink})(okHandler()))

	mux.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/order/12345/cancel?token=s3cr3t", nil))
	e := only(t, sink.got())
	if e.Route != "POST /order/{id}/cancel" {
		t.Errorf("route = %q, want the full mux pattern POST /order/{id}/cancel", e.Route)
	}
}

func TestMiddlewareRedactsPathWithoutPattern(t *testing.T) {
	sink := &fakeSink{}
	h := audit.Middleware(audit.MiddlewareConfig{Sink: sink})(okHandler()) // bare handler: no mux involved

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/order/12345/cancel?token=s3cr3t", nil))
	e := only(t, sink.got())
	if e.Route != "POST /order/{id}/cancel" {
		t.Errorf("route = %q, want POST /order/{id}/cancel", e.Route)
	}

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(
		"POST", "/u/6ba7b810-9dad-11d1-80b4-00c04fd430c8/x/plain/raw-idle", nil))
	if e := last(t, sink.got()); e.Route != "POST /u/{id}/x/plain/raw-idle" {
		t.Errorf("route = %q, want only the UUID segment replaced", e.Route)
	}

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(`POST`, `/search?q=a+"body+secret`, nil))
	e = last(t, sink.got())
	if strings.ContainsAny(e.Route, "?\"") || strings.Contains(e.Route, "secret") {
		t.Errorf("route %q carries query or body data", e.Route)
	}
}

func TestMiddlewareRouteFromMuxHook(t *testing.T) {
	prev := audit.RouteFromMux
	t.Cleanup(func() { audit.RouteFromMux = prev })
	audit.RouteFromMux = func(r *http.Request) string { return "POST /chi/{id}/pattern" }

	sink := &fakeSink{}
	h := audit.Middleware(audit.MiddlewareConfig{Sink: sink})(okHandler())
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/whatever/9", nil))
	if e := only(t, sink.got()); e.Route != "POST /chi/{id}/pattern" {
		t.Errorf("route = %q, want the hook's pattern verbatim", e.Route)
	}
}

func TestMiddlewareCapturesStatus(t *testing.T) {
	cases := []struct {
		name string
		h    http.HandlerFunc
		want int
	}{
		{"WriteHeader(404)", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }, 404},
		{"body without WriteHeader", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("hi")) }, 200},
		{"silent handler defaults to 200", func(w http.ResponseWriter, r *http.Request) {}, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &fakeSink{}
			h := audit.Middleware(audit.MiddlewareConfig{Sink: sink})(tc.h)
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/x", nil))
			if e := only(t, sink.got()); e.Status != tc.want {
				t.Errorf("status = %d, want %d", e.Status, tc.want)
			}
		})
	}
}

func TestMiddlewareUsesWhoAndClientIP(t *testing.T) {
	sink := &fakeSink{}
	h := audit.Middleware(audit.MiddlewareConfig{
		Sink:     sink,
		Who:      func(r *http.Request) (string, string, string) { return "u1", "aaaaaaaaaaa1", "bearer" },
		ClientIP: func(r *http.Request) string { return "10.9.8.7" },
	})(okHandler())

	req := httptest.NewRequest("POST", "/things?secret=1", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("User-Agent", "Agent/2")
	h.ServeHTTP(httptest.NewRecorder(), req)

	e := only(t, sink.got())
	if e.UserID != "u1" || e.SessionID != "aaaaaaaaaaa1" || e.Method != "bearer" {
		t.Errorf("event from Who = %+v", e)
	}
	if e.IP != "10.9.8.7" {
		t.Errorf("ip = %q, want the ClientIP override", e.IP)
	}
	if e.UserAgent != "Agent/2" {
		t.Errorf("user agent = %q", e.UserAgent)
	}
	if e.Type != audit.ActivityType || e.Time.IsZero() {
		t.Errorf("event type/time = %q/%v, want activity and a timestamp", e.Type, e.Time)
	}
	if strings.Contains(e.Route, "secret") {
		t.Errorf("route %q carries the query string", e.Route)
	}
}

func TestMiddlewareSurvivesBrokenSink(t *testing.T) {
	sink := &fakeSink{err: context.DeadlineExceeded}
	called := false
	h := audit.Middleware(audit.MiddlewareConfig{Sink: sink})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusTeapot)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/x", nil))
	if !called || rec.Code != http.StatusTeapot {
		t.Errorf("handler ran=%v status=%d; a broken sink must not touch the request", called, rec.Code)
	}
}

func TestMiddlewareNilSinkPassthrough(t *testing.T) {
	h := audit.Middleware(audit.MiddlewareConfig{})(okHandler())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/x", nil)) // must not panic
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
}

func last(t *testing.T, events []audit.Event) audit.Event {
	t.Helper()
	if len(events) == 0 {
		t.Fatal("sink recorded nothing")
	}
	return events[len(events)-1]
}
