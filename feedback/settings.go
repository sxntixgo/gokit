package feedback

// Settings an admin edits in the app (Settings, Feedback): where feedback goes, with which key, and
// whether the feature is on at all, and which todo list receives it. The environment (FEEDBACK_URL,
// FEEDBACK_KEY, FEEDBACK_LIST) is only the start,
// used until an admin saves in the app.
//
//	store := sqlfeedback.New(db, sqlstore.Postgres, "feedback_settings", sealer)
//	mgr, err := feedback.NewManager(ctx, feedback.ManagerConfig{
//	    Store: store, Env: feedback.Settings{URL: os.Getenv("FEEDBACK_URL"), Key: os.Getenv("FEEDBACK_KEY"),
//	        List: os.Getenv("FEEDBACK_LIST")},
//	    Audit: sink,
//	})
//	send := feedback.Handler(feedback.Config{Settings: mgr.Current, App: "books", Who: who})
//	admin := feedback.AdminHandler(mgr, adminID) // GET the view, PUT a Patch
//
// Off means off: with Enabled false, Handler answers {"enabled": false} and refuses every POST,
// whatever URL and key are stored. The key never leaves a Manager: View says only whether one is set.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/sxntixgo/gokit/audit"
)

// Settings is one complete configuration. Key is plaintext here; a Store seals it underneath.
type Settings struct {
	Enabled bool
	URL     string // the todo app's feedback endpoint, ending in /api/v1/feedback
	Key     string // an API token with only the feedback:write scope
	// List names the todo list that receives it; empty means the list named Feedback. A key
	// limited to one list in todo sends there whatever this says.
	List      string
	UpdatedAt time.Time
	UpdatedBy string
}

// usable says whether these settings can send: switched on, with somewhere to send to and a key.
func (s Settings) usable() bool { return s.Enabled && s.URL != "" && s.Key != "" }

// Store keeps Settings. Load returns found=false while nothing was ever saved. A key the Store
// cannot read back (another app secret) comes back as an error wrapping ErrKeyUnreadable, with the
// other fields filled in.
type Store interface {
	Load(ctx context.Context) (Settings, bool, error)
	Save(ctx context.Context, s Settings) error
}

// ErrKeyUnreadable means the stored key can't be opened (the app secret changed): enter it again.
var ErrKeyUnreadable = errors.New("feedback: the stored key can't be read; enter it again")

// Source says where the live settings come from.
type Source string

const (
	SourceApp Source = "app" // saved in the app
	SourceEnv Source = "env" // FEEDBACK_URL and FEEDBACK_KEY, until someone saves in the app
	SourceOff Source = "off" // nothing set up
)

// View is what the admin screen shows: never the key, only whether there is one.
type View struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
	KeySet  bool   `json:"key_set"`
	List    string `json:"list"`
	// KeyUnreadable: a key is stored but can't be opened (the app secret changed).
	KeyUnreadable bool       `json:"key_unreadable,omitempty"`
	Source        Source     `json:"source"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
	UpdatedBy     string     `json:"updated_by,omitempty"`
}

// Patch changes some fields: nil leaves one as it is. Key "" removes the key.
type Patch struct {
	Enabled *bool   `json:"enabled"`
	URL     *string `json:"url"`
	Key     *string `json:"key"`
	List    *string `json:"list"`
}

// MaxListName is the longest list name Patch.List takes, as todo's list names.
const MaxListName = 100

// ValidationError is a refusal to save, in a sentence for the admin.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

// ManagerConfig sets up a Manager. Store is required.
type ManagerConfig struct {
	Store Store
	// Env is the start: FEEDBACK_URL, FEEDBACK_KEY and FEEDBACK_LIST. Enabled is ignored: URL and
	// Key both set means on.
	Env Settings
	// Audit gets one "feedback.settings.changed" event per save, with the changed field names only.
	Audit audit.Sink
	// Now is for tests (default time.Now).
	Now func() time.Time
}

// Manager holds the live settings in memory over a Store; reads are lock-free.
type Manager struct {
	store      Store
	sink       audit.Sink
	now        func() time.Time
	cur        atomic.Pointer[Settings]
	source     atomic.Value // Source
	unreadable atomic.Bool
	mu         sync.Mutex // one save at a time
}

// NewManager loads the stored settings, or starts from cfg.Env while nothing is stored. A key that
// can't be read back doesn't stop the app: feedback stays off until an admin enters the key again.
func NewManager(ctx context.Context, cfg ManagerConfig) (*Manager, error) {
	if cfg.Store == nil {
		return nil, errors.New("feedback: ManagerConfig.Store is required")
	}
	m := &Manager{store: cfg.Store, sink: cfg.Audit, now: cfg.Now}
	if m.now == nil {
		m.now = time.Now
	}
	stored, found, err := cfg.Store.Load(ctx)
	switch {
	case errors.Is(err, ErrKeyUnreadable):
		slog.Warn("feedback: the stored key can't be read; feedback is off until an admin enters it again")
		m.unreadable.Store(true)
		stored.Key = ""
	case err != nil:
		return nil, fmt.Errorf("feedback: loading the settings: %w", err)
	}
	switch {
	case found:
		m.cur.Store(&stored)
		m.source.Store(SourceApp)
	default:
		env := Settings{URL: strings.TrimSpace(cfg.Env.URL), Key: strings.TrimSpace(cfg.Env.Key),
			List: strings.TrimSpace(cfg.Env.List)}
		env.Enabled = env.URL != "" && env.Key != ""
		m.cur.Store(&env)
		if env.Enabled {
			m.source.Store(SourceEnv)
		} else {
			m.source.Store(SourceOff)
		}
	}
	return m, nil
}

// Current is the live settings, for Config.Settings.
func (m *Manager) Current() Settings { return *m.cur.Load() }

// View is the live settings without the key.
func (m *Manager) View() View {
	s := m.Current()
	v := View{Enabled: s.Enabled, URL: s.URL, KeySet: s.Key != "", List: s.List, KeyUnreadable: m.unreadable.Load(),
		Source: m.source.Load().(Source), UpdatedBy: s.UpdatedBy}
	if !s.UpdatedAt.IsZero() {
		t := s.UpdatedAt.UTC()
		v.UpdatedAt = &t
	}
	return v
}

// Update applies p and saves it. A refused or failed save changes nothing.
func (m *Manager) Update(ctx context.Context, by string, p Patch) (View, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.Current()
	next := cur
	var changed []string
	if p.URL != nil {
		u := strings.TrimSpace(*p.URL)
		if u != "" {
			if err := checkURL(u); err != nil {
				return View{}, err
			}
		}
		if u != cur.URL {
			next.URL = u
			changed = append(changed, "url")
		}
	}
	if p.Key != nil {
		k := strings.TrimSpace(*p.Key)
		if strings.ContainsAny(k, " \t\r\n") || len(k) > 500 {
			return View{}, &ValidationError{"That doesn't look like an API key."}
		}
		if k != cur.Key || m.unreadable.Load() {
			next.Key = k
			changed = append(changed, "key")
		}
	}
	if p.List != nil {
		l := strings.TrimSpace(*p.List)
		if strings.ContainsAny(l, "\r\n\t") || utf8.RuneCountInString(l) > MaxListName {
			return View{}, &ValidationError{fmt.Sprintf("Enter a list name of at most %d characters, on one line.", MaxListName)}
		}
		if l != cur.List {
			next.List = l
			changed = append(changed, "list")
		}
	}
	if p.Enabled != nil && *p.Enabled != cur.Enabled {
		next.Enabled = *p.Enabled
		changed = append(changed, "enabled")
	}
	if next.Enabled && next.URL == "" {
		return View{}, &ValidationError{"Enter the feedback server's address to turn feedback on."}
	}
	if next.Enabled && next.Key == "" {
		return View{}, &ValidationError{"Enter the API key to turn feedback on."}
	}
	if len(changed) == 0 && m.source.Load().(Source) == SourceApp {
		return m.View(), nil
	}
	next.UpdatedAt = m.now().UTC()
	next.UpdatedBy = by
	if err := m.store.Save(ctx, next); err != nil {
		return View{}, fmt.Errorf("feedback: saving the settings: %w", err)
	}
	m.cur.Store(&next)
	m.source.Store(SourceApp)
	if p.Key != nil {
		m.unreadable.Store(false)
	}
	if len(changed) == 0 {
		changed = []string{"saved"} // the environment's values, now kept in the app
	}
	audit.Activity(ctx, m.sink, audit.Event{
		Type: "feedback.settings.changed", UserID: by,
		Detail: map[string]string{"fields": strings.Join(changed, ",")}, // names only, never the key
	})
	return m.View(), nil
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return &ValidationError{"Enter the full address, such as https://todo.example.com/api/v1/feedback."}
	}
	return nil
}

// AdminHandler is the admin screen's endpoint: GET returns the View, PUT (or PATCH) takes a Patch
// as JSON and returns the new View. admin names the signed-in admin; ok=false is a 403. Mount it
// behind the app's own CSRF protection, like its other writes.
func AdminHandler(m *Manager, admin func(r *http.Request) (userID string, ok bool)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(r)
		if !ok {
			reply(w, http.StatusForbidden, map[string]string{"error": "Only an admin can change this."})
			return
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			reply(w, http.StatusOK, m.View())
		case http.MethodPut, http.MethodPatch:
			var p Patch
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&p); err != nil {
				reply(w, http.StatusBadRequest, map[string]string{"error": "Send the settings as JSON."})
				return
			}
			v, err := m.Update(r.Context(), by, p)
			var bad *ValidationError
			switch {
			case errors.As(err, &bad):
				reply(w, http.StatusBadRequest, map[string]string{"error": bad.Msg})
			case err != nil:
				slog.Error("feedback: saving the settings", "err", err)
				reply(w, http.StatusInternalServerError, map[string]string{"error": "The settings could not be saved. Try again."})
			default:
				reply(w, http.StatusOK, v)
			}
		default:
			w.Header().Set("Allow", "GET, PUT, PATCH")
			reply(w, http.StatusMethodNotAllowed, map[string]string{"error": "Use GET or PUT."})
		}
	})
}
