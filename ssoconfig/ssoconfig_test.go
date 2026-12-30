package ssoconfig_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/audit"
	"github.com/sxntixgo/gokit/oidc"
	"github.com/sxntixgo/gokit/ssoconfig"
)

// -- fakes ------------------------------------------------------------------

// memStore is the app's Store: it sees plaintext (sealing belongs to sqlsso),
// records saves and can fail Load or Save on demand.
type memStore struct {
	mu       sync.Mutex
	loaded   ssoconfig.Settings
	found    bool
	loadErr  error // returned by Load (e.g. wrapping ErrSealed)
	saveErr  error // returned by Save
	saves    int
	lastSave ssoconfig.Settings
}

func (s *memStore) Load(context.Context) (ssoconfig.Settings, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loaded, s.found, s.loadErr // like sqlsso: an ErrSealed row still returns its other fields
}

func (s *memStore) Save(_ context.Context, st ssoconfig.Settings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	s.saves++
	s.lastSave = st
	s.loaded, s.found = st, true
	return nil
}

func (s *memStore) state() (int, ssoconfig.Settings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saves, s.lastSave
}

func (s *memStore) setSaveErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saveErr = err
}

// recSink collects audit events.
type recSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *recSink) Record(_ context.Context, e audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

func (r *recSink) all() []audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]audit.Event(nil), r.events...)
}

// -- a minimal test IdP -------------------------------------------------------

func goodIdP(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 "http://" + r.Host,
			"authorization_endpoint": "http://" + r.Host + "/authorize",
			"token_endpoint":         "http://" + r.Host + "/token",
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// deadIdP answers the discovery request with 500: enabling against it must fail.
func deadIdP(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func ptr[T any](v T) *T { return &v }

const secret = "sup3r-s3cret-value"

// enabledPatch enables SSO against the (live) IdP at iss with a fresh secret.
func enabledPatch(iss string) ssoconfig.Patch {
	return ssoconfig.Patch{Enabled: ptr(true), Issuer: ptr(iss), ClientID: ptr("myapp"), ClientSecret: ptr(secret)}
}

// -- tests --------------------------------------------------------------------

func TestNewOffWhenNeverSaved(t *testing.T) {
	m, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: &memStore{}, RedirectURL: "https://app/cb"})
	if err != nil {
		t.Fatal(err)
	}
	if m.Provider() != nil {
		t.Error("no settings saved must mean no provider")
	}
	v := m.View()
	if v.Source != "off" || v.Enabled || v.HasSecret {
		t.Errorf("View = %+v, want the zero view with source off", v)
	}
	if !strings.Contains(m.ButtonLabel(), "SSO") { // "Continue with SSO" when unset
		t.Errorf("ButtonLabel = %q", m.ButtonLabel())
	}
}

func TestNewStartsWithSSOOffWhenSecretUnreadable(t *testing.T) {
	// The app secret changed: the stored client secret cannot be opened. The app must still
	// start (password sign-in is how an admin gets in to fix SSO), with SSO off and the admin
	// page saying the secret has to be re-entered.
	st := &memStore{found: true,
		loaded:  ssoconfig.Settings{Enabled: true, Issuer: "https://idp.example", ClientID: "app"},
		loadErr: fmt.Errorf("sqlsso: stored client secret: %w", ssoconfig.ErrSealed)}
	m, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: st})
	if err != nil {
		t.Fatalf("New with an unreadable stored secret = %v, want it to start", err)
	}
	if m.Provider() != nil {
		t.Error("Provider() is set, want nil: SSO stays off until the secret is re-entered")
	}
	v := m.View()
	if !v.SecretUnreadable || v.Enabled || v.HasSecret || v.Issuer != "https://idp.example" || v.ClientID != "app" {
		t.Errorf("View = %+v, want SecretUnreadable, disabled, no secret, issuer and client id kept", v)
	}
	secret := "new-secret"
	v, err = m.Update(context.Background(), "admin", ssoconfig.Patch{ClientSecret: &secret})
	if err != nil {
		t.Fatalf("Update with a new secret: %v", err)
	}
	if v.SecretUnreadable || !v.HasSecret {
		t.Errorf("after re-entering the secret View = %+v, want SecretUnreadable false and HasSecret", v)
	}
}

func TestNewFailsOnOtherLoadErrors(t *testing.T) {
	st := &memStore{loadErr: errors.New("db down")}
	if _, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: st}); err == nil {
		t.Fatal("New with a broken store succeeded, want the error")
	}
}

func TestSaveStampsAuthorAndTime(t *testing.T) {
	frozen := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	m, err := ssoconfig.New(context.Background(), ssoconfig.Config{
		Store: &memStore{}, Now: func() time.Time { return frozen },
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err := m.Update(context.Background(), "u-42", ssoconfig.Patch{ButtonLabel: ptr("Company SSO")})
	if err != nil {
		t.Fatal(err)
	}
	if !v.UpdatedAt.Equal(frozen) || v.UpdatedBy != "u-42" {
		t.Errorf("View after save = updated_at %v by %q, want %v by u-42", v.UpdatedAt, v.UpdatedBy, frozen)
	}
}

func envSettings() ssoconfig.Settings {
	return ssoconfig.Settings{Enabled: true, Issuer: "https://idp.env", ClientID: "env-app", ClientSecret: "env-secret"}
}

func TestEnvIsUsedUntilASave(t *testing.T) {
	store := &memStore{}
	cfg := ssoconfig.Config{Store: store, Env: envSettings(), RedirectURL: "https://app/cb"}
	m, err := ssoconfig.New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	v := m.View()
	if v.Source != "env" || !v.Enabled || v.Issuer != "https://idp.env" || v.ClientID != "env-app" || !v.HasSecret {
		t.Errorf("View = %+v, want the env settings with source env", v)
	}
	if m.Provider() == nil {
		t.Error("enabled env settings must build a provider")
	}

	v, err = m.Update(context.Background(), "admin", ssoconfig.Patch{ButtonLabel: ptr("Sign in")})
	if err != nil {
		t.Fatal(err)
	}
	if v.Source != "app" || v.Issuer != "https://idp.env" || !v.HasSecret || v.ButtonLabel != "Sign in" {
		t.Errorf("View after a save = %+v, want the app's settings, based on env", v)
	}

	again, err := ssoconfig.New(context.Background(), cfg) // a restart: the save wins
	if err != nil {
		t.Fatal(err)
	}
	if v := again.View(); v.Source != "app" || v.ButtonLabel != "Sign in" || !v.HasSecret {
		t.Errorf("View after a restart = %+v, want the saved settings", v)
	}

	cfg.EnvOnly = true
	back, err := ssoconfig.New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if v := back.View(); v.Source != "env" || v.ButtonLabel == "Sign in" {
		t.Errorf("View with EnvOnly = %+v, want the env settings", v)
	}
}

func TestUnreadableSecretFallsBackToEnv(t *testing.T) {
	m, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: sealedStore{}, Env: envSettings()})
	if err != nil {
		t.Fatal(err)
	}
	if v := m.View(); v.Source != "env" || !v.Enabled || !v.SecretUnreadable || m.Provider() == nil {
		t.Errorf("View = %+v, want working env settings and SecretUnreadable", v)
	}
}

type sealedStore struct{}

func (sealedStore) Load(context.Context) (ssoconfig.Settings, bool, error) {
	return ssoconfig.Settings{Enabled: true, Issuer: "https://idp.app", ClientID: "app"}, true, ssoconfig.ErrSealed
}
func (sealedStore) Save(context.Context, ssoconfig.Settings) error { return nil }

func TestRequiredCannotBeTurnedOff(t *testing.T) {
	store := &memStore{}
	m, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: store, Env: envSettings(), Required: true})
	if err != nil {
		t.Fatal(err)
	}
	var ve *ssoconfig.ValidationError
	if _, err := m.Update(context.Background(), "admin", ssoconfig.Patch{Enabled: ptr(false)}); !errors.As(err, &ve) || ve.Field != "enabled" {
		t.Errorf("turning required SSO off = %v, want a ValidationError for enabled", err)
	}
	if n, _ := store.state(); n != 0 || m.Provider() == nil {
		t.Error("a refused save must change nothing")
	}
}

func TestValidationTable(t *testing.T) {
	cases := []struct {
		name string
		p    ssoconfig.Patch
		want string // ValidationError.Field
	}{
		{"http issuer", ssoconfig.Patch{Enabled: ptr(true), Issuer: ptr("http://idp.example.com"), ClientID: ptr("a"), ClientSecret: ptr(secret)}, "issuer"},
		{"unparsable issuer", ssoconfig.Patch{Enabled: ptr(true), Issuer: ptr("not a url"), ClientID: ptr("a"), ClientSecret: ptr(secret)}, "issuer"},
		{"empty issuer when enabling", ssoconfig.Patch{Enabled: ptr(true), ClientID: ptr("a"), ClientSecret: ptr(secret)}, "issuer"},
		{"no client id", ssoconfig.Patch{Enabled: ptr(true), Issuer: ptr("https://idp.example.com"), ClientSecret: ptr(secret)}, "client_id"},
		{"no secret when none stored", ssoconfig.Patch{Enabled: ptr(true), Issuer: ptr("https://idp.example.com"), ClientID: ptr("a")}, "client_secret"},
		{"empty secret refused", ssoconfig.Patch{ClientSecret: ptr("")}, "client_secret"},
		{"long label", ssoconfig.Patch{ButtonLabel: ptr(strings.Repeat("x", 65))}, "button_label"},
		{"scopes without openid", ssoconfig.Patch{Scopes: ptr([]string{"email", "profile"})}, "scopes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := &memStore{}
			m, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: app, RedirectURL: "https://app/cb"})
			if err != nil {
				t.Fatal(err)
			}
			_, err = m.Update(context.Background(), "admin", tc.p)
			var verr *ssoconfig.ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("Update = %v, want a *ValidationError", err)
			}
			if verr.Field != tc.want {
				t.Errorf("ValidationError.Field = %q, want %q (error: %v)", verr.Field, tc.want, err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error text leaks the secret: %v", err)
			}
			if n, _ := app.state(); n != 0 {
				t.Errorf("invalid settings were saved (%d saves)", n)
			}
		})
	}

	// http is fine for localhost and 127.0.0.1 (development IdPs).
	for _, iss := range []string{"http://localhost:9999", "http://127.0.0.1/realm"} {
		app := &memStore{}
		m, _ := ssoconfig.New(context.Background(), ssoconfig.Config{Store: app})
		if _, err := m.Update(context.Background(), "admin", ssoconfig.Patch{Issuer: ptr(iss)}); err != nil {
			t.Errorf("issuer %s must validate (disabled draft), got %v", iss, err)
		}
	}
}

func TestEnableRequiresDiscovery(t *testing.T) {
	ctx := context.Background()

	// A live IdP: enabling saves, builds the provider and stores defaults.
	live := goodIdP(t)
	app := &memStore{}
	m, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: app, RedirectURL: "https://app/cb"})
	v, err := m.Update(ctx, "admin", enabledPatch(live.URL))
	if err != nil {
		t.Fatal(err)
	}
	if m.Provider() == nil || v.Source != "app" || !v.Enabled || !v.HasSecret {
		t.Fatalf("after enabling: provider=%v view=%+v", m.Provider(), v)
	}
	if n, saved := app.state(); n != 1 || saved.ClientSecret != secret {
		t.Errorf("store got %d saves with secret %q; want the plaintext once", n, saved.ClientSecret)
	}

	// A dead IdP: enabling is refused, nothing is stored, no provider appears.
	dead := deadIdP(t)
	app2 := &memStore{}
	m2, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: app2})
	if _, err := m2.Update(ctx, "admin", enabledPatch(dead.URL)); !errors.Is(err, oidc.ErrDiscovery) {
		t.Errorf("enabling against a dead IdP = %v, want it to wrap ErrDiscovery", err)
	}
	if n, _ := app2.state(); n != 0 {
		t.Errorf("a refused enable must not save (%d saves)", n)
	}
	if m2.Provider() != nil {
		t.Error("a refused enable must leave the provider nil")
	}

	// Test itself discovers without saving.
	md, err := m.Test(ctx, live.URL)
	if err != nil || md.AuthorizationEndpoint == "" {
		t.Errorf("Test against the live IdP = %+v, %v", md, err)
	}
	if _, err := m2.Test(ctx, dead.URL); !errors.Is(err, oidc.ErrDiscovery) {
		t.Errorf("Test against a dead IdP = %v, want ErrDiscovery", err)
	}
	if n, _ := app2.state(); n != 0 {
		t.Error("Test must never save")
	}

	// Editing while already enabled needs no network: the dead IdP stays untouched.
	m3, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: &memStore{}}) // unused; label edit below on m2's live twin
	_ = m3
	labelOnly := ssoconfig.Patch{ButtonLabel: ptr("Log in with the office IdP")}
	if _, err := m.Update(ctx, "admin", labelOnly); err != nil {
		t.Errorf("label-only edit while enabled must not need discovery: %v", err)
	}
}

func TestSecretKeepReplaceReject(t *testing.T) {
	ctx := context.Background()
	live := goodIdP(t)
	app := &memStore{}
	m, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: app})
	if _, err := m.Update(ctx, "admin", enabledPatch(live.URL)); err != nil {
		t.Fatal(err)
	}

	// No ClientSecret in the patch keeps the stored one (and needs no network).
	if _, err := m.Update(ctx, "admin", ssoconfig.Patch{ClientID: ptr("myapp2")}); err != nil {
		t.Fatal(err)
	}
	if _, saved := app.state(); saved.ClientSecret != secret {
		t.Errorf("omitting ClientSecret must keep the old one, store now has %q", saved.ClientSecret)
	}

	// A value replaces it.
	if _, err := m.Update(ctx, "admin", ssoconfig.Patch{ClientSecret: ptr("brand-new")}); err != nil {
		t.Fatal(err)
	}
	if _, saved := app.state(); saved.ClientSecret != "brand-new" {
		t.Errorf("ClientSecret patch must replace, store has %q", saved.ClientSecret)
	}

	// "" is refused with a typed error and changes nothing.
	_, err := m.Update(ctx, "admin", ssoconfig.Patch{ClientSecret: ptr("")})
	var verr *ssoconfig.ValidationError
	if !errors.As(err, &verr) || verr.Field != "client_secret" {
		t.Errorf("empty ClientSecret = %v, want a client_secret ValidationError", err)
	}
	if _, saved := app.state(); saved.ClientSecret != "brand-new" {
		t.Error("refused secret patch must not touch the store")
	}
}

func TestAuditFieldsAndNoSecretLeak(t *testing.T) {
	ctx := context.Background()
	live := goodIdP(t)
	sink := &recSink{}
	m, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: &memStore{}, Audit: sink})

	if _, err := m.Update(ctx, "admin", enabledPatch(live.URL)); err != nil {
		t.Fatal(err)
	}
	evs := sink.all()
	if len(evs) != 1 {
		t.Fatalf("first save audited %d events, want 1: %+v", len(evs), evs)
	}
	e := evs[0]
	if e.Type != "sso.settings.changed" || e.UserID != "admin" {
		t.Errorf("event = %+v, want type sso.settings.changed by admin", e)
	}
	if got := e.Detail["fields"]; got != "enabled,issuer,client_id,client_secret" {
		t.Errorf("Detail[fields] = %q, want the four names actually changed", got)
	}

	// A second save changes only the label: exactly that field is listed.
	if _, err := m.Update(ctx, "admin", ssoconfig.Patch{ButtonLabel: ptr("Company SSO")}); err != nil {
		t.Fatal(err)
	}
	evs = sink.all()
	if len(evs) != 2 || evs[1].Detail["fields"] != "button_label" {
		t.Fatalf("second save audited %+v, want only button_label", evs[1:])
	}

	// No event carries the secret anywhere — every string of every event is checked.
	for _, ev := range sink.all() {
		joined := fmt.Sprint(ev.Type, ev.UserID, ev.Login, ev.Method, ev.SessionID, ev.IP,
			ev.UserAgent, ev.Reason, ev.Action, ev.Target, ev.Route)
		for k, v := range ev.Detail {
			joined += k + v
		}
		if strings.Contains(joined, secret) || strings.Contains(joined, "brand-new") {
			t.Errorf("audit event leaks a secret: %+v", ev)
		}
	}
}

func TestFailedSaveKeepsOldProvider(t *testing.T) {
	ctx := context.Background()
	live := goodIdP(t)
	app := &memStore{}
	sink := &recSink{}
	m, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: app, Audit: sink})
	if _, err := m.Update(ctx, "admin", enabledPatch(live.URL)); err != nil {
		t.Fatal(err)
	}
	before := m.Provider()
	viewBefore := m.View()

	app.setSaveErr(errors.New("db is on fire"))
	if _, err := m.Update(ctx, "admin", ssoconfig.Patch{ButtonLabel: ptr("Changed")}); err == nil {
		t.Fatal("a failing Save must fail Update")
	}
	if m.Provider() != before {
		t.Error("failed save swapped the provider; it must keep the old one")
	}
	after := m.View()
	if after.ButtonLabel != viewBefore.ButtonLabel || !after.Enabled {
		t.Errorf("View changed after a failed save: %+v", after)
	}
	if len(sink.all()) != 1 {
		t.Error("a failed save must not be audited")
	}
}

func TestFailedDiscoveryKeepsOldProvider(t *testing.T) {
	ctx := context.Background()
	live, dead := goodIdP(t), deadIdP(t)
	app := &memStore{}
	m, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: app})
	if _, err := m.Update(ctx, "admin", enabledPatch(live.URL)); err != nil {
		t.Fatal(err)
	}
	before := m.Provider()

	if _, err := m.Update(ctx, "admin", ssoconfig.Patch{Issuer: ptr(dead.URL)}); !errors.Is(err, oidc.ErrDiscovery) {
		t.Fatalf("pointing an enabled SSO at a dead issuer = %v, want ErrDiscovery", err)
	}
	if m.Provider() != before {
		t.Error("refused change must leave the working provider in place")
	}
}

func TestViewNeverCarriesTheSecret(t *testing.T) {
	ctx := context.Background()
	live := goodIdP(t)
	m, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: &memStore{}, RedirectURL: "https://app/cb"})
	if _, err := m.Update(ctx, "admin", enabledPatch(live.URL)); err != nil {
		t.Fatal(err)
	}
	v := m.View()
	if !v.HasSecret {
		t.Error("HasSecret must be true once one is stored")
	}
	if strings.Contains(fmt.Sprintf("%+v %v %v", v, v.Issuer, v.ClientID), secret) {
		t.Errorf("View leaks the secret: %+v", v)
	}

	// New() over a saved row reports HasSecret from the stored value.
	app := &memStore{}
	if err := app.Save(ctx, ssoconfig.Settings{Enabled: true, Issuer: live.URL, ClientID: "a", ClientSecret: secret}); err != nil {
		t.Fatal(err)
	}
	m2, err := ssoconfig.New(ctx, ssoconfig.Config{Store: app})
	if err != nil {
		t.Fatal(err)
	}
	v2 := m2.View()
	if v2.Source != "app" || !v2.HasSecret || m2.Provider() == nil {
		t.Errorf("New over a saved enabled row = %+v provider=%v", v2, m2.Provider())
	}

	// Disabling needs no network and drops the provider.
	m3, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: &memStore{loaded: ssoconfig.Settings{
		Enabled: true, Issuer: live.URL, ClientID: "a", ClientSecret: secret}, found: true}})
	if _, err := m3.Update(ctx, "admin", ssoconfig.Patch{Enabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if m3.Provider() != nil {
		t.Error("disabling SSO must drop the provider")
	}
}

func TestConcurrentProviderDuringUpdate(t *testing.T) {
	ctx := context.Background()
	live := goodIdP(t)
	m, _ := ssoconfig.New(ctx, ssoconfig.Config{Store: &memStore{}, RedirectURL: "https://app/cb"})
	if _, err := m.Update(ctx, "admin", enabledPatch(live.URL)); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 { // readers hammer the atomic accessors while a writer saves
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// A live login page calls exactly these; none may ever see a torn state.
				_ = m.Provider()
				_ = m.View()
				_ = m.ButtonLabel()
			}
		}()
	}
	for i := range 20 {
		if _, err := m.Update(ctx, "admin", ssoconfig.Patch{ButtonLabel: ptr(fmt.Sprintf("SSO %d", i))}); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait() // go test -race is the actual assertion here
}

// A row saved before groups joined the default scopes loads as today's default; a list an admin
// chose stays as it is.
func TestStoredOldDefaultScopesLoadAsTodaysDefault(t *testing.T) {
	for _, c := range []struct{ stored, want []string }{
		{[]string{"openid", "email", "profile"}, []string{"openid", "email", "profile", "groups"}},
		{[]string{"openid", "profile"}, []string{"openid", "profile"}},
	} {
		st := &memStore{found: true, loaded: ssoconfig.Settings{Issuer: "https://idp.example", ClientID: "app", Scopes: c.stored}}
		m, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: st})
		if err != nil {
			t.Fatal(err)
		}
		if got := m.View().Scopes; strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Errorf("stored %v: View().Scopes = %v, want %v", c.stored, got, c.want)
		}
	}
}

// NeedScopes are asked for whatever list was saved; with no NeedScopes the list is used as it is.
func TestNeedScopesAreAlwaysAskedFor(t *testing.T) {
	idp := goodIdP(t)
	for _, c := range []struct {
		stored, need []string
		want         string
	}{
		{[]string{"openid", "profile", "email"}, []string{"email", "groups"}, "openid profile email groups"},
		{[]string{"openid", "profile"}, []string{"email", "groups"}, "openid profile email groups"},
		{nil, []string{"groups"}, "openid email profile groups"},
		{[]string{"openid", "profile"}, nil, "openid profile"},
	} {
		st := &memStore{found: true, loaded: ssoconfig.Settings{Enabled: true, Issuer: idp.URL, ClientID: "app", ClientSecret: "s", Scopes: c.stored}}
		m, err := ssoconfig.New(context.Background(), ssoconfig.Config{Store: st, RedirectURL: "https://app/cb", NeedScopes: c.need})
		if err != nil {
			t.Fatal(err)
		}
		u, err := m.Provider().AuthCodeURL(context.Background(), oidc.Flow{State: "s", Nonce: "n", Verifier: strings.Repeat("v", 43)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := url.Parse(u)
		if got := parsed.Query().Get("scope"); got != c.want {
			t.Errorf("stored %v, need %v: scope %q, want %q", c.stored, c.need, got, c.want)
		}
	}
}
