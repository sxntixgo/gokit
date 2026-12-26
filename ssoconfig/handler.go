package ssoconfig

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/sxntixgo/gokit/oidc"
)

// maxPatch bounds a request body: five short fields.
const maxPatch = 64 << 10

// Handler serves an admin screen's three requests on one path:
//
//	GET  …       the View
//	PUT  …       a Patch; answers with the new View
//	POST …/test  {"issuer": "…"}: discovery only, saves nothing;
//	             {"ok": true, "authorization_endpoint": "…"}
//
// A refused field is 400 {"field", "reason", "error"}, a provider that doesn't
// answer 502 {"error"}. It checks no permission and no CSRF token: mount it
// behind the app's own admin guard. actor names who asks, for UpdatedBy and
// the audit trail.
func (m *Manager) Handler(actor func(*http.Request) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		test := strings.HasSuffix(r.URL.Path, "/test")
		switch {
		case r.Method == http.MethodGet && !test:
			reply(w, http.StatusOK, m.View())
		case r.Method == http.MethodPut && !test:
			var patch Patch
			if !read(w, r, &patch) {
				return
			}
			view, err := m.Update(r.Context(), actor(r), patch)
			if err != nil {
				refuse(w, err)
				return
			}
			reply(w, http.StatusOK, view)
		case r.Method == http.MethodPost && test:
			var body struct {
				Issuer string `json:"issuer"`
			}
			if !read(w, r, &body) {
				return
			}
			meta, err := m.Test(r.Context(), strings.TrimSpace(body.Issuer))
			if err != nil {
				refuse(w, err)
				return
			}
			reply(w, http.StatusOK, map[string]any{"ok": true, "authorization_endpoint": meta.AuthorizationEndpoint})
		default:
			reply(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	})
}

func read(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPatch))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		reply(w, http.StatusBadRequest, map[string]string{"error": "send the settings as a JSON object"})
		return false
	}
	return true
}

func refuse(w http.ResponseWriter, err error) {
	var invalid *ValidationError
	switch {
	case errors.As(err, &invalid):
		reply(w, http.StatusBadRequest, map[string]string{"field": invalid.Field, "reason": invalid.Reason, "error": invalid.Reason})
	case errors.Is(err, oidc.ErrDiscovery):
		reply(w, http.StatusBadGateway, map[string]string{"error": "the provider did not answer at that issuer URL"})
	default: // the store: its errors are for the log, not for a browser
		reply(w, http.StatusInternalServerError, map[string]string{"error": "the settings could not be saved"})
	}
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client went away; nothing to do about it
}
