// Package audit records who did what when: sign-ins, session changes and API
// activity as Events handed to a Sink. Sinks are tiny interfaces — log them
// with slog (NewSlog), fan out to several (Multi), or persist them
// (audit/sqlaudit). session.Manager records the session events itself once
// given a sink; app code records sign-ins and anything else worth keeping:
//
//	audit.Activity(ctx, sink, audit.Event{Type: audit.SignInOK, UserID: "42"})
//	audit.Activity(ctx, sink, audit.Event{Type: audit.SignInFailed, Login: typedName, Reason: "bad_password"})
//
// Events must never carry secrets: no tokens (session ids are hash prefixes),
// no passwords, no bodies. The helpers here cap oversized fields instead of
// failing the caller — a broken or slow audit trail must never break a
// request. This package imports only the standard library and never imports
// session (session imports audit, not the other way around).
package audit

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"time"
	"unicode/utf8"
)

// Event types. The session Manager records the middle five automatically;
// apps record SignInOK / SignInFailed at login and everything else as
// ActivityType (an API call, a task deletion).
const (
	SignInOK       = "signin.ok"
	SignInFailed   = "signin.failed"
	SignOut        = "signout"
	SignOutAll     = "signout.all"
	SessionStart   = "session.start"
	SessionRotate  = "session.rotate"
	SessionExpired = "session.expired"
	// ActivityType is the generic Type for API calls and anything else an
	// app wants in the trail. The task list spells this constant "Activity",
	// but the helper that records it is named Activity too — one package
	// cannot export two identifiers called Activity, so the constant carries
	// a suffix. Its value is still "activity".
	ActivityType = "activity"
)

// Size caps applied by Activity and RequestInfo: oversized input is cut
// down, never rejected, because an audit trail must not be able to fail the
// request it describes.
const (
	maxLoginLen       = 254 // what someone typed as a login name at sign-in
	maxUserAgentLen   = 256
	maxDetailKeys     = 8
	maxDetailValueLen = 200
)

// Event is one thing that happened: a sign-in, a rotation, an API call. Type
// and Time are set by Activity when zero; the rest are filled by whoever
// records (see each field for who).
type Event struct {
	Time time.Time // when it happened; UTC now when left zero
	Type string    // one of the constants above

	// UserID is whose action this was — "" when unknown, e.g. a failed
	// sign-in attempt for an account that does not exist. Login and Reason
	// still describe the attempt itself.
	UserID string
	// Login is what was typed at the form or returned by the IdP as the
	// username. Never a password, even on failure. Capped at 254 chars.
	Login string
	// Method is how they authenticated: "oidc", "password", "bearer",
	// "api_token" ... app-defined; session sets "cookie" or "bearer".
	Method string
	// SessionID is the first 12 hex chars of the session ID hash — enough
	// to tie one sign-in's events together, useless to a thief. Never a
	// token.
	SessionID string

	IP        string // client IP as the app gives it (the app owns proxy rules)
	UserAgent string // User-Agent header, truncated to 256 chars by RequestInfo

	// Reason is a short machine code for failures: "bad_password",
	// "sso_state", "expired" ... empty on success.
	Reason string

	// Activity fields (Type == ActivityType); empty for sign-in and session
	// events.
	Action string // "http.post" from the middleware, or app-defined: "task.delete"
	Target string // what was touched: "task:123", "course:intro-go"; "" if none
	Route  string // mux pattern ("DELETE /api/v1/tasks/{id}"), never a query string
	Status int    // HTTP status for middleware events; 0 otherwise

	// Detail is a small bag for facts that don't fit above: at most 8 keys
	// of at most 200 chars each, e.g. {"mfa": "totp"} on a sign-in. Never
	// secrets or bodies.
	Detail map[string]string
}

// Sink is anything that stores events: a database (audit/sqlaudit), a log
// file, a SIEM webhook. Record must not block long; Multi runs sinks serially
// and Activity treats an error as something to log, never something to fail
// the request with.
type Sink interface {
	Record(ctx context.Context, e Event) error
}

// RequestInfo extracts the client IP and User-Agent for an Event: a non-empty
// ip wins over RemoteAddr (that is where session.Config.ClientIP's
// proxy-aware answer goes), and RemoteAddr loses its ":port". The User-Agent
// comes back truncated to 256 chars, ready for Event.UserAgent.
func RequestInfo(r *http.Request, ip string) (ipOut, userAgent string) {
	ipOut = ip
	if ipOut == "" {
		ipOut = r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			ipOut = host // RemoteAddr is "ip:port"; the port is noise here
		}
	}
	return ipOut, truncate(r.UserAgent(), maxUserAgentLen)
}

// NewSlog returns a Sink that logs events through l (slog.Default when nil):
// one structured line per event at INFO, or WARN for failures — failed
// sign-ins and responses with status >= 400. Every non-empty field becomes an
// attribute and each Detail key a "detail_<key>" attribute, so JSON log
// pipelines can query the trail without a database.
func NewSlog(l *slog.Logger) Sink {
	if l == nil {
		l = slog.Default()
	}
	return slogSink{l: l}
}

type slogSink struct{ l *slog.Logger }

func (s slogSink) Record(ctx context.Context, e Event) error {
	attrs := make([]any, 0, 16)
	add := func(name, val string) {
		if val != "" {
			attrs = append(attrs, slog.String(name, val))
		}
	}
	add("type", e.Type)
	if !e.Time.IsZero() {
		add("event_time", e.Time.Format(time.RFC3339Nano)) // the handler stamps its own time too
	}
	add("user_id", e.UserID)
	add("login", e.Login)
	add("method", e.Method)
	add("session_id", e.SessionID)
	add("ip", e.IP)
	add("user_agent", e.UserAgent)
	add("reason", e.Reason)
	add("action", e.Action)
	add("target", e.Target)
	add("route", e.Route)
	if e.Status != 0 {
		attrs = append(attrs, slog.Int("status", e.Status))
	}
	keys := make([]string, 0, len(e.Detail))
	for k := range e.Detail {
		keys = append(keys, k)
	}
	sort.Strings(keys) // deterministic attribute order in the log line
	for _, k := range keys {
		add("detail_"+k, e.Detail[k])
	}

	level := slog.LevelInfo
	if e.Type == SignInFailed || (e.Status >= 400 && e.Status <= 599) {
		level = slog.LevelWarn
	}
	s.l.Log(ctx, level, "audit", attrs...)
	return nil
}

// Multi records every event on all sinks serially and returns the first error
// — but only after calling them all, so one broken sink never blinds the
// others. Use it to log and persist at once: audit.Multi(dbSink, slogSink).
func Multi(sinks ...Sink) Sink { return multiSink{sinks: sinks} }

type multiSink struct{ sinks []Sink }

func (m multiSink) Record(ctx context.Context, e Event) error {
	var first error
	for _, s := range m.sinks {
		if err := s.Record(ctx, e); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Activity is the entry point for app code and for session.Manager: it fills
// Type with "activity" and Time with now when they are zero, caps oversized
// fields (login 254 chars, user agent 256 chars, Detail at most 8 keys of at
// most 200 chars each — extras dropped), records the event and returns
// nothing: a sink failure is logged through slog, never handed to the caller.
// A broken audit trail must never fail the request it describes.
func Activity(ctx context.Context, s Sink, e Event) {
	if s == nil { // no trail configured is not an error for anyone
		return
	}
	if e.Type == "" {
		e.Type = ActivityType
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if err := s.Record(ctx, sanitize(e)); err != nil {
		slog.Default().Warn("audit: sink failed", "type", e.Type, "user_id", e.UserID, "error", err)
	}
}

// sanitize enforces the size caps without mutating the caller's map.
func sanitize(e Event) Event {
	e.Login = truncate(e.Login, maxLoginLen)
	e.UserAgent = truncate(e.UserAgent, maxUserAgentLen)
	if len(e.Detail) <= maxDetailKeys && detailFits(e.Detail) {
		return e
	}
	keys := make([]string, 0, len(e.Detail))
	for k := range e.Detail {
		keys = append(keys, k)
	}
	sort.Strings(keys) // drop deterministically: the alphabetically last keys go
	kept := make(map[string]string, min(len(e.Detail), maxDetailKeys))
	for _, k := range keys {
		if len(kept) == maxDetailKeys {
			break
		}
		kept[k] = truncate(e.Detail[k], maxDetailValueLen)
	}
	e.Detail = kept
	return e
}

func detailFits(d map[string]string) bool {
	for _, v := range d {
		if len(v) > maxDetailValueLen {
			return false
		}
	}
	return true
}

// truncate cuts s to at most max bytes without splitting a UTF-8 rune.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
