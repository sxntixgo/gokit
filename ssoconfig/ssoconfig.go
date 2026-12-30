// Package ssoconfig manages the SSO settings an admin edits inside the app:
// which OIDC issuer to use, which client, what the login button says. The
// alternative — SSO fixed in environment variables, so changing it means a
// redeploy — is exactly what this package replaces. Both keep working: the
// environment's settings are the start, used until an admin saves in the app.
//
// The app provides a Store (ssoconfig/sqlsso for SQL databases); the Manager
// keeps everything in memory on top of it:
//
//	sealer, err := ssoconfig.NewSealer([]byte(appSecret)) // ≥ 32 bytes
//	store := sqlsso.New(db, sqlstore.Postgres, "sso_settings", sealer)
//	mgr, err := ssoconfig.New(ctx, ssoconfig.Config{
//	    Store: store, RedirectURL: "https://app.example.com/auth/sso/callback",
//	    Audit: logger, // optional: every change is audited (never the secret)
//	})
//	if err != nil {
//	    return err // ErrSealed here means: re-enter the client secret
//	}
//
// The login page draws mgr.Provider() when it is not nil; the admin screen
// shows mgr.View(), applies edits with mgr.Update(ctx, userID, patch) and
// checks a typed issuer with mgr.Test before saving. Provider/View/ButtonLabel
// are lock-free reads: an HTTP handler calls them on every request while an
// admin saves in parallel — the swap is atomic, so SSO never goes down to fix
// its settings.
//
// Two rules hold everywhere:
//
//   - The client secret never appears in View, in audit events or in any
//     error text: only field names and booleans leave a Manager.
//   - A save that fails — validation, discovery or the Store — changes
//     nothing: the previous provider keeps serving logins.
package ssoconfig

import (
	"context"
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
	"github.com/sxntixgo/gokit/oidc"
)

// DefaultButtonLabel is what ButtonLabel returns while no custom one is set.
const DefaultButtonLabel = "Continue with SSO"

// maxButtonLabelLen matches the column width in sqlsso, so a label that
// validates is a label that stores without truncation.
const maxButtonLabelLen = 64

// groups is asked for too: Authelia sends a person's groups only with that scope (Authentik puts them
// in profile and ignores a scope it has no mapping for), and the apps decide who may sign in by them.
var defaultScopes = []string{"openid", "email", "profile", "groups"}

// oldDefaultScopes is what a save stored before groups was added: such a row means "the default",
// so it loads as today's default (else an app moved to Authelia sees no groups and refuses everyone).
var oldDefaultScopes = []string{"openid", "email", "profile"}

// Source says where the effective settings come from.
type Source string

const (
	SourceEnv Source = "env" // Config.Env set an issuer and nobody saved in the app yet
	SourceApp Source = "app" // live settings are the stored ones
	SourceOff Source = "off" // nothing configured yet: SSO hidden, form empty
)

// Settings is one complete configuration. ClientSecret is plaintext here —
// sealing belongs underneath the Store (sqlsso does it); the Manager never
// echoes it out anywhere.
type Settings struct {
	Enabled bool `json:"enabled"` // false keeps the password form as the only door
	// Issuer is the OIDC issuer URL, https:// except for localhost IdPs.
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	ClientSecret string    `json:"-"` // never serialized: it is the credential
	ButtonLabel  string    `json:"button_label"`
	Scopes       []string  `json:"scopes,omitempty"` // empty means openid email profile groups
	UpdatedAt    time.Time `json:"updated_at"`
	UpdatedBy    string    `json:"updated_by"` // user id of whoever saved last
}

// clone deep-copies the slice so a caller can never mutate live settings
// through a returned value.
func (s Settings) clone() Settings {
	s.Scopes = append([]string(nil), s.Scopes...)
	return s
}

// isZero reports "nothing ever configured", which is what SourceOff means —
// distinct from saved-then-disabled, where the form still has values to show.
func (s Settings) isZero() bool {
	return !s.Enabled && s.Issuer == "" && s.ClientID == "" && s.ClientSecret == "" &&
		s.ButtonLabel == "" && len(s.Scopes) == 0 && s.UpdatedAt.IsZero() && s.UpdatedBy == ""
}

// Store is the persistence one app needs. It sees and stores plaintext —
// sealing belongs underneath it (see sqlsso's Sealer). Load reports "never
// saved" with found=false and a nil error; any real read failure, ErrSealed
// included, must come back as an error so New refuses to start pretending SSO
// is off when the row exists but its secret cannot be opened.
type Store interface {
	Load(ctx context.Context) (Settings, bool, error)
	Save(ctx context.Context, s Settings) error
}

// ValidationError names the first bad field of a Patch so an admin form can
// highlight it. The message never quotes values — one of them may be the
// client secret.
type ValidationError struct {
	Field  string // "issuer", "client_id", "client_secret", "button_label", "scopes" or "enabled"
	Reason string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("ssoconfig: invalid %s: %s", e.Field, e.Reason)
}

// View is what the admin screen shows. There is no secret field by design;
// HasSecret says whether one is configured so the form can ask for a new one
// only when needed.
type View struct {
	Source           Source    `json:"source"` // env, app or off
	Enabled          bool      `json:"enabled"`
	Issuer           string    `json:"issuer"`
	ClientID         string    `json:"client_id"`
	ButtonLabel      string    `json:"button_label"` // effective label, default filled in
	Scopes           []string  `json:"scopes"`
	HasSecret        bool      `json:"has_secret"`
	SecretUnreadable bool      `json:"secret_unreadable"` // stored secret could not be decrypted (app secret changed): re-enter it
	RedirectURL      string    `json:"redirect_url"`      // paste this into the IdP's client setup
	UpdatedAt        time.Time `json:"updated_at"`
	UpdatedBy        string    `json:"updated_by"`
}

// Patch is a partial update: nil fields stay as they are. ClientSecret set to
// "" is refused (*ValidationError) — clearing the secret must be an explicit
// choice, not the zero value of a form field that forgot it.
type Patch struct {
	Enabled      *bool     `json:"enabled,omitempty"`
	Issuer       *string   `json:"issuer,omitempty"`
	ClientID     *string   `json:"client_id,omitempty"`
	ClientSecret *string   `json:"client_secret,omitempty"` // nil keeps the stored one
	ButtonLabel  *string   `json:"button_label,omitempty"`
	Scopes       *[]string `json:"scopes,omitempty"`
}

// Config wires a Manager. Only Store is required.
type Config struct {
	Store Store
	// Env holds SSO configured through environment variables (env.Load or
	// flags). It is used until an admin saves in the app: that save starts from
	// these values (the client secret included) and wins from then on. It is
	// also what the app falls back to when the stored secret cannot be opened.
	Env Settings
	// EnvOnly ignores what is stored, at start. It is the way back in for an app
	// whose only door is SSO, after a save that locked everybody out: start once
	// with it, save working settings, and start without it again.
	EnvOnly bool
	// Required says SSO is the only way to sign in: Update refuses to turn it
	// off.
	Required bool
	// RedirectURL is this app's OIDC callback, reported in View for the
	// operator to paste into the IdP.
	RedirectURL string
	// NeedScopes are asked for whatever the settings list (e.g. "email" to find
	// people by their verified e-mail, "groups" to decide who may sign in): a
	// list saved long ago, or typed by an admin, can't leave them out.
	NeedScopes []string
	// Audit receives one event per successful save (type
	// "sso.settings.changed", Detail listing changed field names only). A nil
	// Sink skips it; a failing one never fails a save (audit.Activity).
	Audit audit.Sink
	// HTTPClient is used for discovery in Update and Test; nil means the
	// oidc default (10s timeout).
	HTTPClient *http.Client
	// Now defaults to time.Now.
	Now func() time.Time
}

// Manager answers "how does SSO work right now" without locks and applies
// admin changes with validation, discovery and audit around the Store. Safe
// for concurrent use: Provider/View/ButtonLabel are atomic loads an HTTP
// handler may call at any rate while Update saves elsewhere.
type Manager struct {
	required    bool
	redirectURL string
	needScopes  []string
	sink        audit.Sink
	httpClient  *http.Client
	now         func() time.Time

	store Store

	// mu serializes Update against itself (read-modify-write of settings).
	mu sync.Mutex
	// cur and provider are swapped together, after a save succeeded; readers
	// never see half an update.
	cur              atomic.Pointer[Settings]
	provider         atomic.Pointer[oidc.Provider] // nil while disabled
	fromEnv          atomic.Bool                   // live settings are Config.Env's; cleared by a save
	secretUnreadable atomic.Bool                   // the stored secret failed to open at New; cleared by a save with a new secret
}

// New loads the stored settings (or takes Env's) and returns a Manager with
// the provider built if SSO is enabled — without any network call, so a down
// IdP never blocks startup. A Store failure propagates: starting with SSO
// is fatal, except ErrSealed (the app secret changed, so the stored client
// secret cannot be opened): then the app must still start, so an admin can get
// in to fix SSO — with Env's settings when there are some, else with SSO off
// and password sign-in. View reports SecretUnreadable until an Update supplies
// a new client secret.
func New(ctx context.Context, cfg Config) (*Manager, error) {
	if cfg.Store == nil {
		return nil, errors.New("ssoconfig: Config.Store is required")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	m := &Manager{
		required: cfg.Required, redirectURL: cfg.RedirectURL, needScopes: append([]string(nil), cfg.NeedScopes...), sink: cfg.Audit,
		httpClient: cfg.HTTPClient, now: now, store: cfg.Store,
	}

	settings, found := cfg.Env, false
	if !cfg.EnvOnly {
		stored, ok, err := cfg.Store.Load(ctx)
		switch {
		case errors.Is(err, ErrSealed) && ok:
			slog.Warn("ssoconfig: stored client secret unreadable (app secret changed?); an admin has to re-enter it", "err", err)
			m.secretUnreadable.Store(true)
			stored.Enabled, stored.ClientSecret = false, "" // off until the secret is re-entered
			ok = cfg.Env.Issuer == ""                       // the environment's settings still work
		case err != nil:
			return nil, fmt.Errorf("ssoconfig: loading SSO settings: %w", err)
		}
		if ok {
			settings, found = stored, true
			if equalScopes(settings.Scopes, oldDefaultScopes) {
				settings.Scopes = append([]string(nil), defaultScopes...)
			}
		}
	}
	m.fromEnv.Store(!found && cfg.Env.Issuer != "")
	settings = settings.clone()
	m.cur.Store(&settings)
	if settings.Enabled {
		m.provider.Store(m.newProvider(settings)) // lazy: no network until first login
	}
	return m, nil
}

// Provider returns the live OIDC provider, or nil when SSO is off. A handler
// must re-check it per request: saving new settings replaces the value, it
// never mutates a returned provider.
func (m *Manager) Provider() *oidc.Provider { return m.provider.Load() }

// ButtonLabel returns the configured button text or DefaultButtonLabel, for
// the login page.
func (m *Manager) ButtonLabel() string {
	if l := m.cur.Load().ButtonLabel; l != "" {
		return l
	}
	return DefaultButtonLabel
}

// View snapshots the current state for the admin screen — never the secret.
func (m *Manager) View() View {
	s := *m.cur.Load()
	src := SourceApp
	switch {
	case m.fromEnv.Load():
		src = SourceEnv
	case s.isZero():
		src = SourceOff
	}
	return View{
		Source: src, Enabled: s.Enabled, Issuer: s.Issuer, ClientID: s.ClientID,
		ButtonLabel: m.ButtonLabel(), Scopes: append([]string(nil), s.Scopes...),
		HasSecret: s.ClientSecret != "", RedirectURL: m.redirectURL,
		UpdatedAt: s.UpdatedAt, UpdatedBy: s.UpdatedBy, SecretUnreadable: m.secretUnreadable.Load(),
	}
}

// Update applies patch and, if everything checks out, saves it and swaps the
// live provider atomically. The sequence is validation → discovery (only when
// SSO becomes enabled or the issuer changed) → save → swap; a failure at any
// step changes nothing: old settings, old provider, no audit event. On
// success it returns the new View.
//
// actorID is whoever pressed save; it lands in the audit event and in
// Settings.UpdatedBy. Update never fails because of the Sink (audit.Activity).
func (m *Manager) Update(ctx context.Context, actorID string, patch Patch) (View, error) {
	// An explicit "" secret is refused before anything else touches it: it
	// would otherwise look like "no change" on an empty store and like a
	// silent clear on a filled one. Clearing SSO means disabling it.
	if patch.ClientSecret != nil && *patch.ClientSecret == "" {
		return View{}, &ValidationError{Field: "client_secret",
			Reason: "cannot be set to empty; leave it unset to keep the stored secret"}
	}
	if m.required && patch.Enabled != nil && !*patch.Enabled {
		return View{}, &ValidationError{Field: "enabled",
			Reason: "cannot be turned off; it is the only way to sign in"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	old := *m.cur.Load()
	next := old.clone()
	changed := next.apply(patch) // mutated copy; live state untouched until a save lands
	if err := validate(&next); err != nil {
		return View{}, err
	}
	if len(next.Scopes) == 0 {
		next.Scopes = append([]string(nil), defaultScopes...)
	}

	// Enabling (or repointing an enabled SSO at another issuer) must prove the
	// issuer answers discovery first: saving a broken one would swap a working
	// provider for a login page that errors on every click. Editing anything
	// else while already enabled needs no network — disabling never does.
	var prov *oidc.Provider
	if next.Enabled {
		needProbe := !old.Enabled || old.Issuer != next.Issuer
		if needProbe {
			p := m.newProvider(next)
			if _, err := p.Metadata(ctx); err != nil { // wraps oidc.ErrDiscovery
				return View{}, fmt.Errorf("ssoconfig: the issuer is not reachable as an OIDC provider: %w", err)
			}
			prov = p // metadata already cached inside it
		} else {
			prov = m.newProvider(next) // endpoints re-discover lazily, like at startup
		}
	}

	next.UpdatedAt = m.now()
	next.UpdatedBy = actorID
	if err := m.store.Save(ctx, next); err != nil {
		return View{}, fmt.Errorf("ssoconfig: saving SSO settings: %w", err)
	}

	m.cur.Store(&next)
	m.fromEnv.Store(false)
	if patch.ClientSecret != nil {
		m.secretUnreadable.Store(false)
	}
	if next.Enabled { // prov is non-nil whenever enabled: probed, or freshly lazy-built
		m.provider.Store(prov)
	} else {
		m.provider.Store(nil) // disabling drops SSO from the login page atomically
	}

	fields := strings.Join(changed, ",")
	audit.Activity(ctx, m.sink, audit.Event{
		Type: "sso.settings.changed", UserID: actorID,
		Detail: map[string]string{"fields": fields}, // names only — never values
	})
	return m.View(), nil
}

// Test runs OIDC discovery against issuer without saving anything, so the
// admin screen can answer "is this URL right?" before a save. The returned
// metadata is what oidc.Provider will use; errors wrap oidc.ErrDiscovery.
func (m *Manager) Test(ctx context.Context, issuer string) (*oidc.Metadata, error) {
	p := oidc.New(oidc.Config{Issuer: strings.TrimSpace(issuer), HTTPClient: m.httpClient})
	return p.Metadata(ctx)
}

// newProvider builds the oidc.Provider these settings describe. No network:
// discovery happens on first use (or in Update's probe).
func (m *Manager) newProvider(s Settings) *oidc.Provider {
	return oidc.New(oidc.Config{
		Issuer:       s.Issuer,
		ClientID:     s.ClientID,
		ClientSecret: s.ClientSecret,
		RedirectURL:  m.redirectURL,
		Scopes:       m.scopes(s.Scopes),
		HTTPClient:   m.httpClient,
	})
}

// scopes is what the provider asks for: the settings' list (the default when empty) plus every
// NeedScopes entry it lacks.
func (m *Manager) scopes(list []string) []string {
	if len(list) == 0 && len(m.needScopes) == 0 {
		return nil // oidc's own default
	}
	if len(list) == 0 {
		list = defaultScopes
	}
	out := append([]string(nil), list...)
	for _, need := range m.needScopes {
		if !containsStr(out, need) {
			out = append(out, need)
		}
	}
	return out
}

// apply copies patch onto s and returns the names of fields whose value
// actually changed, in a stable order for the audit detail. A ClientSecret
// pointer is reported as changed only when it differs from what was stored;
// comparison stays internal — no name or count leaves with a value attached.
func (s *Settings) apply(p Patch) []string {
	var changed []string
	add := func(name string, did bool) {
		if did {
			changed = append(changed, name)
		}
	}
	if p.Enabled != nil && *p.Enabled != s.Enabled {
		s.Enabled = *p.Enabled
		add("enabled", true)
	}
	if p.Issuer != nil && strings.TrimSpace(*p.Issuer) != s.Issuer {
		s.Issuer = strings.TrimSpace(*p.Issuer)
		add("issuer", true)
	}
	if p.ClientID != nil && strings.TrimSpace(*p.ClientID) != s.ClientID {
		s.ClientID = strings.TrimSpace(*p.ClientID)
		add("client_id", true)
	}
	if p.ClientSecret != nil && *p.ClientSecret != s.ClientSecret {
		s.ClientSecret = *p.ClientSecret
		add("client_secret", true)
	}
	if p.ButtonLabel != nil && strings.TrimSpace(*p.ButtonLabel) != s.ButtonLabel {
		s.ButtonLabel = strings.TrimSpace(*p.ButtonLabel)
		add("button_label", true)
	}
	if p.Scopes != nil && !equalScopes(s.Scopes, *p.Scopes) {
		s.Scopes = append([]string(nil), *p.Scopes...)
		add("scopes", true)
	}
	return changed
}

func equalScopes(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// validate checks the resulting settings before anything is saved. It runs on
// every Update, not only when enabling: half-typed issuer or client values
// must fail loudly even while SSO stays off, and it has to run before any
// network call — an invalid URL would otherwise surface as a confusing
// discovery error instead of naming its field.
func validate(s *Settings) error {
	bad := func(field, reason string) error { return &ValidationError{Field: field, Reason: reason} }

	// Even while disabled nothing invalid is stored: an issuer typed now is
	// the one used the day someone flips the switch. Empty means "unset yet",
	// which only the enabled branch below refuses.
	if s.Issuer != "" {
		if err := checkIssuer(s.Issuer); err != nil {
			return err
		}
	} else if s.Enabled {
		return &ValidationError{Field: "issuer", Reason: "is required when SSO is enabled"}
	}
	if s.Enabled && s.ClientID == "" {
		return bad("client_id", "is required when SSO is enabled")
	}
	if s.Enabled && s.ClientSecret == "" {
		return bad("client_secret", "is required when SSO is enabled; enter the client's secret")
	}

	if utf8.RuneCountInString(s.ButtonLabel) > maxButtonLabelLen {
		return bad("button_label", fmt.Sprintf("must be at most %d characters", maxButtonLabelLen))
	}
	if len(s.Scopes) > 0 && !containsStr(s.Scopes, "openid") {
		return bad("scopes", `must include "openid"; it is what makes this OIDC login, not plain OAuth`)
	}
	return nil
}

func checkIssuer(issuer string) error {
	bad := func(reason string) error { return &ValidationError{Field: "issuer", Reason: reason} }
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return bad("must be an absolute URL like https://id.example.com/realms/main")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		// Development IdPs on the laptop: same rule session cookie secure
		// flags use, host exact — a suffix match would trust evilexample.com.
		if u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" {
			return nil
		}
		return bad("must use https (http is only allowed for localhost and 127.0.0.1)")
	default:
		return bad("must use https")
	}
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
