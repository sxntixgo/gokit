// Package feedback is the server side of an app's Feedback button: the browser posts what the
// person wrote (and up to three screenshots) to the app, and Handler forwards it to a todo app's
// POST /api/v1/feedback with this app's feedback-only key, so the key never reaches the browser.
// What arrives there becomes a task in the key owner's list named List (Feedback when empty), or
// in the one list the key is limited to.
//
//	h := feedback.Handler(feedback.Config{
//	    URL: os.Getenv("FEEDBACK_URL"), Key: os.Getenv("FEEDBACK_KEY"), App: "books", Version: version,
//	    Who: func(r *http.Request) (string, bool) { u, ok := currentUser(r); return u.Name + " <" + u.Email + ">", ok },
//	})
//	mux.Handle("/api/feedback", h) // GET says whether to show the button, POST sends
//
// Mount it behind the app's own same-origin/CSRF protection, like its other POST endpoints. With
// URL or Key empty the handler answers GET with {"enabled": false} and refuses POST, so the button
// stays hidden until both are set.
package feedback

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The limits match the todo app's, so a refusal is explained here rather than relayed.
const (
	MaxPictures     = 3
	MaxPictureBytes = 5 << 20
	MaxMessage      = 5000
	maxBody         = MaxPictures*MaxPictureBytes + 1<<20
)

// Config sets up Handler. App and Who are required for it to send anything, and either Settings
// or URL and Key.
type Config struct {
	// Settings, when set, is read on every request (Manager.Current): the admin's switch, address
	// and key apply at once, and URL and Key below are ignored.
	Settings func() Settings
	URL      string // the todo app's feedback endpoint, ending in /api/v1/feedback
	Key      string // an API token with only the feedback:write scope
	List     string // optional: the todo list that receives it (default: the list named Feedback)
	App      string // how this app is named in the task title: lowercase, e.g. "books"
	Version  string // optional: the build, shown in the task
	// Who names the signed-in person for the task ("Name <email>"); ok=false means not signed
	// in, which is a 401.
	Who func(r *http.Request) (who string, ok bool)
	// PerHour caps what one person may send in an hour (default 10).
	PerHour int
	// Client defaults to one with a 20-second timeout.
	Client *http.Client
	// Now is for tests (default time.Now).
	Now func() time.Time
}

// Handler answers GET with {"enabled": bool} and takes POST multipart/form-data with message,
// page (the path the person was on) and pictures. It replies 201 {"ok": true}, or an
// {"error": "<sentence>"} with 400/401/405/413/429, or 502 when the todo app didn't take it.
func Handler(cfg Config) http.Handler {
	if cfg.PerHour <= 0 {
		cfg.PerHour = 10
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 20 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	lim := &limiter{perHour: cfg.PerHour, seen: map[string][]time.Time{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := cfg // this request's view of the settings
		if cfg.Settings != nil {
			live := cfg.Settings()
			cfg.URL, cfg.Key, cfg.List = "", "", ""
			if live.usable() {
				cfg.URL, cfg.Key, cfg.List = live.URL, live.Key, live.List
			}
		}
		enabled := cfg.URL != "" && cfg.Key != "" && cfg.App != "" && cfg.Who != nil
		switch {
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			reply(w, http.StatusOK, map[string]bool{"enabled": enabled})
			return
		case r.Method != http.MethodPost:
			w.Header().Set("Allow", "GET, POST")
			reply(w, http.StatusMethodNotAllowed, map[string]string{"error": "Use GET or POST."})
			return
		case !enabled:
			reply(w, http.StatusNotFound, map[string]string{"error": "Feedback is not set up for this app."})
			return
		}
		who, ok := cfg.Who(r)
		if !ok {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "Sign in to send feedback."})
			return
		}
		if !lim.allow(who, cfg.Now()) {
			reply(w, http.StatusTooManyRequests, map[string]string{"error": "That's a lot of feedback for one hour. Try again later."})
			return
		}
		form, status, msg := read(w, r)
		if status != 0 {
			reply(w, status, map[string]string{"error": msg})
			return
		}
		defer func() { _ = form.RemoveAll() }()
		if err := send(r, cfg, who, form); err != nil {
			slog.Warn("feedback: the todo app did not take it", "app", cfg.App, "err", err)
			reply(w, http.StatusBadGateway, map[string]string{"error": "Feedback could not be sent right now. Try again later."})
			return
		}
		reply(w, http.StatusCreated, map[string]bool{"ok": true})
	})
}

// read parses and checks the browser's form; a non-zero status is a refusal with its sentence.
func read(w http.ResponseWriter, r *http.Request) (*multipart.Form, int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, http.StatusRequestEntityTooLarge, "Send at most 3 pictures of 5 MB each."
		}
		return nil, http.StatusBadRequest, "Send the feedback as a form."
	}
	form := r.MultipartForm
	refuse := func(msg string) (*multipart.Form, int, string) {
		_ = form.RemoveAll()
		return nil, http.StatusBadRequest, msg
	}
	message := strings.TrimSpace(first(form.Value["message"]))
	switch {
	case message == "":
		return refuse("Write what you'd like to say.")
	case utf8.RuneCountInString(message) > MaxMessage:
		return refuse(fmt.Sprintf("Keep it under %d characters.", MaxMessage))
	case len(form.File["pictures"]) > MaxPictures:
		return refuse("Add at most 3 pictures.")
	}
	for _, fh := range form.File["pictures"] {
		if fh.Size > MaxPictureBytes {
			return refuse("A picture may be at most 5 MB.")
		}
		if t := sniff(fh); t != "image/png" && t != "image/jpeg" {
			return refuse("Pictures must be PNG or JPEG.")
		}
	}
	return form, 0, ""
}

func sniff(fh *multipart.FileHeader) string {
	f, err := fh.Open()
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	return http.DetectContentType(head[:n])
}

// send posts the feedback on to the todo app as a fresh multipart form.
func send(r *http.Request, cfg Config, who string, form *multipart.Form) error {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fields := [][2]string{
		{"app", cfg.App}, {"version", cfg.Version}, {"sender", who}, {"list", strings.TrimSpace(cfg.List)},
		{"message", strings.TrimSpace(first(form.Value["message"]))},
		{"page", clip(strings.TrimSpace(first(form.Value["page"])), 500)},
		{"browser", clip(r.UserAgent(), 300)},
	}
	for _, f := range fields {
		if f[1] != "" {
			_ = mw.WriteField(f[0], f[1]) // writes to a bytes.Buffer don't fail
		}
	}
	for _, fh := range form.File["pictures"] {
		if err := copyPicture(mw, fh); err != nil {
			return err
		}
	}
	_ = mw.Close()
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, cfg.URL, &body)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+cfg.Key)
	resp, err := cfg.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, bytes.TrimSpace(detail))
	}
	return nil
}

func copyPicture(mw *multipart.Writer, fh *multipart.FileHeader) error {
	f, err := fh.Open()
	if err != nil {
		return fmt.Errorf("open picture: %w", err)
	}
	defer f.Close()
	part, _ := mw.CreateFormFile("pictures", fh.Filename) // a bytes.Buffer writer: no error
	if _, err := io.Copy(part, f); err != nil {
		return fmt.Errorf("copy picture: %w", err)
	}
	return nil
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// limiter counts each person's sends over the last hour, in memory (it resets on restart).
type limiter struct {
	mu      sync.Mutex
	perHour int
	seen    map[string][]time.Time
}

func (l *limiter) allow(who string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-time.Hour)
	kept := l.seen[who][:0]
	for _, t := range l.seen[who] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.perHour {
		l.seen[who] = kept
		return false
	}
	l.seen[who] = append(kept, now)
	return true
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client went away; nothing to do about it
}
