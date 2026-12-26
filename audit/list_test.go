package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/audit"
)

// lister hands back its events (already newest first) and keeps the filter
// it was asked with; err makes it fail.
type lister struct {
	events []audit.Event
	got    audit.Filter
	err    error
}

func (l *lister) List(_ context.Context, f audit.Filter) ([]audit.Event, error) {
	l.got = f
	if l.err != nil {
		return nil, l.err
	}
	out := l.events[min(f.Offset, len(l.events)):]
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func get(t *testing.T, h http.Handler, query string) (*httptest.ResponseRecorder, audit.Page) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/admin/activity"+query, nil))
	var p audit.Page
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatalf("body %q: %v", rec.Body.String(), err)
		}
	}
	return rec, p
}

var t0 = time.Date(2035, 1, 2, 3, 4, 5, 0, time.UTC)

func TestListHandlerPage(t *testing.T) {
	l := &lister{events: []audit.Event{
		{Time: t0.Add(3 * time.Second), Type: audit.ActivityType, UserID: "u1", Action: "http.delete",
			Route: "DELETE /api/v1/tasks/{id}", Target: "task:9", Status: 204, IP: "192.0.2.1", SessionID: "abc123"},
		{Time: t0.Add(2 * time.Second), Type: audit.SignInFailed, Login: "who@example.com", Reason: "bad_password",
			Detail: map[string]string{"k": "v"}},
		{Time: t0.Add(time.Second), Type: audit.SignInOK, UserID: "u2", Method: "oidc", UserAgent: "curl/8"},
		{Time: t0, Type: audit.SignInOK, UserID: "u1"},
	}}
	var asked []string
	names := func(_ context.Context, ids []string) map[string]string {
		asked = ids
		return map[string]string{"u1": "Ann"}
	}
	h := audit.ListHandler(l, names)

	rec, p := get(t, h, "?user=u1&type=signin.ok,%20activity&type=signin.failed&since=2035-01-01T00:00:00Z&until=2035-02-01T00:00:00%2B01:00&limit=3&offset=0")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, cache %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	want := audit.Filter{UserID: "u1", Types: []string{"signin.ok", "activity", "signin.failed"},
		Since: time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC), Until: time.Date(2035, 1, 31, 23, 0, 0, 0, time.UTC), Limit: 4}
	if !reflect.DeepEqual(l.got, want) {
		t.Fatalf("filter %+v, want %+v (limit +1 to see a next page)", l.got, want)
	}
	if len(p.Events) != 3 || !p.More || !p.Until.Equal(want.Until) {
		t.Fatalf("page: %d events, more %v, until %v", len(p.Events), p.More, p.Until)
	}
	if !reflect.DeepEqual(asked, []string{"u1", "u2"}) {
		t.Fatalf("names asked for %v, want the page's distinct ids", asked)
	}
	e := p.Events[0]
	if e.UserName != "Ann" || e.Action != "http.delete" || e.Route != "DELETE /api/v1/tasks/{id}" || e.Target != "task:9" ||
		e.Status != 204 || e.IP != "192.0.2.1" || e.Session != "abc123" || !e.Time.Equal(t0.Add(3*time.Second)) {
		t.Fatalf("event 0 = %+v", e)
	}
	if e := p.Events[1]; e.Login != "who@example.com" || e.Reason != "bad_password" || e.Detail["k"] != "v" || e.UserName != "" {
		t.Fatalf("event 1 = %+v", e)
	}
	if e := p.Events[2]; e.UserID != "u2" || e.UserName != "" || e.Method != "oidc" || e.UserAgent != "curl/8" {
		t.Fatalf("event 2 = %+v (u2 has no name)", e)
	}

	// The last page: no more.
	if _, p := get(t, h, "?limit=3&offset=3"); len(p.Events) != 1 || p.More {
		t.Fatalf("last page: %d events, more %v", len(p.Events), p.More)
	}
}

func TestListHandlerDefaults(t *testing.T) {
	l := &lister{}
	before := time.Now().UTC()
	rec, p := get(t, audit.ListHandler(l, nil), "")
	if rec.Code != http.StatusOK || l.got.Limit != audit.DefaultPage+1 || l.got.Offset != 0 || l.got.UserID != "" || l.got.Types != nil {
		t.Fatalf("status %d filter %+v", rec.Code, l.got)
	}
	if l.got.Until.Before(before) || l.got.Until.After(time.Now().Add(2*time.Second)) || l.got.Until.Nanosecond() != 0 {
		t.Fatalf("until %v, want now, whole seconds, so the current second is included", l.got.Until)
	}
	if p.Events == nil || len(p.Events) != 0 || p.More || !strings.Contains(rec.Body.String(), `"events":[]`) {
		t.Fatalf("empty page body %s", rec.Body.String())
	}
}

func TestListHandlerRefuses(t *testing.T) {
	h := audit.ListHandler(&lister{}, nil)
	for query, code := range map[string]string{
		"?since=yesterday":  "bad_since",
		"?until=2035-01-01": "bad_until",
		"?limit=0":          "bad_limit",
		"?limit=201":        "bad_limit",
		"?limit=x":          "bad_limit",
		"?offset=-1":        "bad_offset",
		"?offset=10001":     "bad_offset",
		"?offset=y":         "bad_offset",
	} {
		rec, _ := get(t, h, query)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"error":"`+code+`"`) {
			t.Errorf("%s: %d %s, want 400 %s", query, rec.Code, rec.Body.String(), code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/admin/activity", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", rec.Code)
	}
	rec, _ = get(t, audit.ListHandler(&lister{err: errors.New("db down")}, nil), "")
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "db down") {
		t.Fatalf("store error: %d %s (the cause stays in the server)", rec.Code, rec.Body.String())
	}
}
