package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Filter picks events for an admin's activity screen. Zero fields don't
// filter: the zero Filter is "everything, newest first, no cap".
type Filter struct {
	UserID string    // only this user's events
	Types  []string  // only these types (SignInFailed, ActivityType ...)
	Since  time.Time // at or after
	Until  time.Time // strictly before
	Limit  int       // at most this many; <= 0 means no cap
	Offset int       // skip this many first (paging); <= 0 means none
}

// Lister is the read side ListHandler needs; audit/sqlaudit.Store has it.
type Lister interface {
	List(ctx context.Context, f Filter) ([]Event, error)
}

// Paging bounds for ListHandler.
const (
	DefaultPage = 50
	MaxPage     = 200
	MaxOffset   = 10000 // deeper than this, narrow the time range instead
)

// EventOut is one event as ListHandler sends it.
type EventOut struct {
	Time      time.Time         `json:"time"`
	Type      string            `json:"type"`
	UserID    string            `json:"user_id,omitempty"`
	UserName  string            `json:"user_name,omitempty"`
	Login     string            `json:"login,omitempty"`
	Method    string            `json:"method,omitempty"`
	Session   string            `json:"session,omitempty"`
	IP        string            `json:"ip,omitempty"`
	UserAgent string            `json:"user_agent,omitempty"`
	Reason    string            `json:"reason,omitempty"`
	Action    string            `json:"action,omitempty"`
	Target    string            `json:"target,omitempty"`
	Route     string            `json:"route,omitempty"`
	Status    int               `json:"status,omitempty"`
	Detail    map[string]string `json:"detail,omitempty"`
}

// Page is ListHandler's answer. Until is the cut-off this page was read
// with: send it back with the next offset, so events recorded meanwhile
// don't shift the pages.
type Page struct {
	Events []EventOut `json:"events"`
	More   bool       `json:"more"`
	Until  time.Time  `json:"until"`
}

// ListHandler serves an admin's activity screen as one GET:
//
//	?user=<id>&type=signin.failed,activity&since=<RFC 3339>&until=<RFC 3339>&limit=50&offset=0
//
// and answers a Page, newest first. A bad parameter is 400 {"error":
// "bad_<name>"}; a failing store 500 {"error": "audit_unavailable"}. names,
// when not nil, turns the page's user ids into display names (ids it leaves
// out stay nameless). Like ssoconfig.Handler it checks no permission: mount
// it behind the app's admin guard, and refuse API tokens there.
func ListHandler(l Lister, names func(ctx context.Context, ids []string) map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			listReply(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		f, bad := parseFilter(r)
		if bad != "" {
			listReply(w, http.StatusBadRequest, map[string]string{"error": "bad_" + bad})
			return
		}
		want := f.Limit
		f.Limit++ // one extra row says whether there is a next page
		events, err := l.List(r.Context(), f)
		if err != nil {
			listReply(w, http.StatusInternalServerError, map[string]string{"error": "audit_unavailable"})
			return
		}
		page := Page{Events: make([]EventOut, 0, min(len(events), want)), Until: f.Until}
		if len(events) > want {
			events, page.More = events[:want], true
		}
		var who map[string]string
		if names != nil {
			who = names(r.Context(), userIDs(events))
		}
		for _, e := range events {
			page.Events = append(page.Events, EventOut{
				Time: e.Time.UTC(), Type: e.Type, UserID: e.UserID, UserName: who[e.UserID],
				Login: e.Login, Method: e.Method, Session: e.SessionID, IP: e.IP, UserAgent: e.UserAgent,
				Reason: e.Reason, Action: e.Action, Target: e.Target, Route: e.Route, Status: e.Status,
				Detail: e.Detail,
			})
		}
		listReply(w, http.StatusOK, page)
	})
}

// parseFilter reads the query; bad names the first parameter it refused.
// Until defaults to now (truncated to seconds, what SQLite stores), so a
// first page pins its own cut-off.
func parseFilter(r *http.Request) (f Filter, bad string) {
	q := r.URL.Query()
	f.UserID = strings.TrimSpace(q.Get("user"))
	for _, v := range q["type"] {
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" {
				f.Types = append(f.Types, t)
			}
		}
	}
	var err error
	if f.Since, err = queryTime(q.Get("since")); err != nil {
		return f, "since"
	}
	if f.Until, err = queryTime(q.Get("until")); err != nil {
		return f, "until"
	}
	if f.Until.IsZero() {
		f.Until = time.Now().UTC().Truncate(time.Second).Add(time.Second)
	}
	if f.Limit, err = queryInt(q.Get("limit"), DefaultPage); err != nil || f.Limit < 1 || f.Limit > MaxPage {
		return f, "limit"
	}
	if f.Offset, err = queryInt(q.Get("offset"), 0); err != nil || f.Offset < 0 || f.Offset > MaxOffset {
		return f, "offset"
	}
	return f, ""
}

func queryTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	return t.UTC(), err
}

func queryInt(s string, def int) (int, error) {
	if s == "" {
		return def, nil
	}
	return strconv.Atoi(s)
}

// userIDs lists the page's distinct non-empty user ids in first-seen order.
func userIDs(events []Event) []string {
	seen := map[string]bool{}
	var ids []string
	for _, e := range events {
		if e.UserID != "" && !seen[e.UserID] {
			seen[e.UserID] = true
			ids = append(ids, e.UserID)
		}
	}
	return ids
}

func listReply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store") // who did what is not for shared caches
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
