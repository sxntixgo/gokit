package audit

import (
	"net/http"
	"strings"
)

// RouteFromMux is the plug for routers that keep their matched pattern in a
// place only they can read (chi stores it under its own context key, and this
// package imports nothing but the standard library). Apps set it once at
// startup; Middleware calls it before falling back to http.Request.Pattern:
//
//	audit.RouteFromMux = func(r *http.Request) string {
//	    rc := chi.RouteCtx(r.Context()) // any router accessor works
//	    if rc == nil {
//	        return ""
//	    }
//	    return rc.RoutesPattern() // empty means "no pattern", middleware falls back
//	}
//
// Set it during init, not per request: Middleware is built once and the hook
// must be safe for concurrent use.
var RouteFromMux func(r *http.Request) string

// MiddlewareConfig configures Middleware; the zero value records nothing
// (no sink), which is a valid way to leave activity logging off.
type MiddlewareConfig struct {
	// Sink receives one Activity event per matching request. Required —
	// without it Middleware passes requests straight through.
	Sink Sink
	// Who tells the trail who made the request: user id, first 12 chars of
	// their session id hash (session.HashToken(token)[:12]) and the auth
	// method ("cookie"/"bearer"). Apps read these from wherever their auth
	// middleware left them — audit stays out of that business. nil records
	// anonymous events.
	Who func(r *http.Request) (userID, sessionPrefix, method string)
	// ClientIP returns the real client address behind a reverse proxy (see
	// session.Config.ClientIP); empty falls back to RemoteAddr. Passed to
	// RequestInfo.
	ClientIP func(r *http.Request) string
	// Methods limits recording to these HTTP methods; default POST, PUT,
	// PATCH and DELETE — state-changing calls, not page views.
	Methods []string
	// Skip returns true for requests that should never be recorded (health
	// checks, metrics scrapes). nil skips nothing.
	Skip func(r *http.Request) bool
}

// Middleware records an Activity event for every API call it passes: Action
// "http.<method>", Route from the mux pattern (RouteFromMux hook or
// http.Request.Pattern) or as method plus path with digit-only and UUID-like
// segments replaced by {id}, user and auth method from Who, IP/User-Agent
// from RequestInfo, response status from a thin ResponseWriter wrapper. It
// never reads the body and never records the query string. Recording is
// best-effort — a broken sink logs a warning and the request proceeds
// untouched.
func Middleware(cfg MiddlewareConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if cfg.Sink == nil {
			return next // nothing to record into: don't even wrap the writer
		}
		methods := make(map[string]bool, len(cfg.Methods))
		for _, m := range cfg.Methods {
			methods[strings.ToUpper(m)] = true
		}
		if len(methods) == 0 {
			methods = map[string]bool{"POST": true, "PUT": true, "PATCH": true, "DELETE": true}
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !methods[r.Method] || (cfg.Skip != nil && cfg.Skip(r)) {
				next.ServeHTTP(w, r)
				return
			}
			sw := &statusWriter{ResponseWriter: w}
			next.ServeHTTP(sw, r)

			var provided string
			if cfg.ClientIP != nil {
				provided = cfg.ClientIP(r)
			}
			ip, ua := RequestInfo(r, provided)
			e := Event{
				Action:    "http." + strings.ToLower(r.Method),
				Route:     routeFor(r),
				IP:        ip,
				UserAgent: ua,
				Status:    sw.code(),
			}
			if cfg.Who != nil {
				e.UserID, e.SessionID, e.Method = cfg.Who(r)
			}
			Activity(r.Context(), cfg.Sink, e) // sets Type/Time; logs sink failures itself
		})
	}
}

// routeFor resolves the event Route: the router's pattern when a hook or the
// stdlib mux provides one ("DELETE /api/v1/tasks/{id}", method prefix and
// parameter placeholders included), otherwise the request method plus the
// path with identifying segments masked. Never the raw URL — no query string,
// ever.
func routeFor(r *http.Request) string {
	if RouteFromMux != nil {
		if p := RouteFromMux(r); p != "" {
			return p
		}
	}
	if r.Pattern != "" { // stdlib mux: already "POST /order/{id}/cancel" style
		return r.Pattern
	}
	return r.Method + " " + redactPath(r.URL.Path)
}

// redactPath replaces digit-only and UUID-like segments with {id}, so an
// uninstrumented route still cannot leak which record was touched:
// /order/12345/cancel becomes /order/{id}/cancel.
func redactPath(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if isNumeric(s) || isUUIDLike(s) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

func isNumeric(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isUUIDLike(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 { // the hyphen groups of 8-4-4-4-12
			if c != '-' {
				return false
			}
			continue
		}
		if !(('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')) {
			return false
		}
	}
	return true
}

// statusWriter remembers the first WriteHeader call; handlers that only write
// a body (or nothing) implicitly answered 200.
type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusWriter) WriteHeader(code int) {
	if !s.wrote {
		s.status, s.wrote = code, true
	}
	s.ResponseWriter.WriteHeader(code) // superfluous calls keep behaving as before
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if !s.wrote {
		s.status, s.wrote = http.StatusOK, true
	}
	return s.ResponseWriter.Write(b)
}

// code is what the client will see: first explicit status, else 200 — even a
// handler that returned without writing anything answered 200.
func (s *statusWriter) code() int {
	if s.wrote {
		return s.status
	}
	return http.StatusOK
}
