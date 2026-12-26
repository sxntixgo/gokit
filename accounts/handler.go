package accounts

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
)

// maxBody bounds a request body: two short fields.
const maxBody = 4 << 10

// Handler serves the admin's screen under base, such as "/api/admin/accounts":
//
//	GET    base                the Overview
//	PUT    base/registration   {"open": false}; answers with the new Overview
//	PATCH  base/{id}           {"role": "admin", "status": "active"}, one or both; the new Account
//	DELETE base/{id}           204
//
// Errors are {"error": "…"}, with text to show. It checks no permission and no
// CSRF token: mount it behind the app's own admin guard, for signed-in people
// and not for API keys. actor is the id of the account that asks.
func (m *Manager) Handler(base string, actor func(*http.Request) string) http.Handler {
	base = strings.TrimSuffix(base, "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, who := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/"), actor(r)
		switch {
		case r.Method == http.MethodGet && id == "":
			m.overview(w, r, who)
		case r.Method == http.MethodPut && id == "registration":
			var body struct {
				Open *bool `json:"open"`
			}
			if !read(w, r, &body) {
				return
			}
			if body.Open == nil {
				reply(w, http.StatusBadRequest, problem("say whether registration is open"))
				return
			}
			if err := m.SetRegistrationOpen(r.Context(), who, *body.Open); err != nil {
				refuse(w, err)
				return
			}
			m.overview(w, r, who)
		case r.Method == http.MethodPatch && id != "":
			var body struct {
				Role   Role   `json:"role"`
				Status Status `json:"status"`
			}
			if !read(w, r, &body) {
				return
			}
			a, err := m.Change(r.Context(), who, id, body.Role, body.Status)
			if err != nil {
				refuse(w, err)
				return
			}
			reply(w, http.StatusOK, a)
		case r.Method == http.MethodDelete && id != "":
			if err := m.Delete(r.Context(), who, id); err != nil {
				refuse(w, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			reply(w, http.StatusMethodNotAllowed, problem("method not allowed"))
		}
	})
}

func (m *Manager) overview(w http.ResponseWriter, r *http.Request, who string) {
	o, err := m.Overview(r.Context(), who)
	if err != nil {
		refuse(w, err)
		return
	}
	reply(w, http.StatusOK, o)
}

func read(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		reply(w, http.StatusBadRequest, problem("send a JSON object"))
		return false
	}
	return true
}

func refuse(w http.ResponseWriter, err error) {
	for known, status := range map[error]int{
		ErrNotFound: http.StatusNotFound, ErrNotAdmin: http.StatusForbidden, ErrInvalid: http.StatusBadRequest,
		ErrSelf: http.StatusConflict, ErrSSORole: http.StatusConflict,
	} {
		if errors.Is(err, known) {
			reply(w, status, problem(known.Error()))
			return
		}
	}
	slog.Error("accounts: request failed", "error", err) // a store's error is for the log, not for a browser
	reply(w, http.StatusInternalServerError, problem("the server could not do this"))
}

func problem(text string) map[string]string { return map[string]string{"error": text} }

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client went away; nothing to do about it
}
