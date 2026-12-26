package accounts_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/accounts"
	"github.com/sxntixgo/gokit/accounts/accountstest"
	"github.com/sxntixgo/gokit/audit"
)

type trail struct{ events []audit.Event }

func (t *trail) Record(_ context.Context, e audit.Event) error {
	t.events = append(t.events, e)
	return nil
}

type fixture struct {
	store *accountstest.Memory
	m     *accounts.Manager
	sso   bool
	ended []string
	trail trail
}

var ctx = context.Background()

// newFixture has an admin "ada", another admin "alan", a user "uma", a waiting "will" and "sam", an SSO user.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{store: &accountstest.Memory{}}
	for i, a := range []accounts.Account{
		{ID: "ada", Role: accounts.Admin, Status: accounts.Active}, {ID: "alan", Role: accounts.Admin, Status: accounts.Active},
		{ID: "uma", Role: accounts.User, Status: accounts.Active}, {ID: "will", Role: accounts.User, Status: accounts.Waiting},
		{ID: "sam", Role: accounts.User, Status: accounts.Active, SSO: true},
	} {
		a.Login, a.Created = a.ID, time.Unix(int64(i), 0).UTC()
		if err := f.store.Create(ctx, a, "hash"); err != nil {
			t.Fatal(err)
		}
	}
	f.m = accounts.New(accounts.Config{Store: f.store, SSO: func() bool { return f.sso }, Audit: &f.trail,
		EndSessions: func(_ context.Context, id string) error { f.ended = append(f.ended, id); return nil }})
	return f
}

func TestMemoryConformance(t *testing.T) {
	accountstest.LocalConformance(t, func(*testing.T) accounts.LocalStore { return &accountstest.Memory{} })
}

func TestCanRegister(t *testing.T) {
	f := newFixture(t)
	if err := f.m.CanRegister(ctx); err != nil {
		t.Errorf("at first = %v; want open", err)
	}
	f.sso = true
	if err := f.m.CanRegister(ctx); !errors.Is(err, accounts.ErrClosedBySSO) {
		t.Errorf("with SSO = %v; want ErrClosedBySSO", err)
	}
	f.sso = false
	if err := f.m.SetRegistrationOpen(ctx, "ada", false); err != nil {
		t.Fatal(err)
	}
	if err := f.m.CanRegister(ctx); !errors.Is(err, accounts.ErrClosed) {
		t.Errorf("after turning it off = %v; want ErrClosed", err)
	}
	f.store.Fail = errors.New("disk full")
	if err := f.m.CanRegister(ctx); !errors.Is(err, f.store.Fail) {
		t.Errorf("with a broken store = %v; it must not open registration", err)
	}
}

func TestChange(t *testing.T) {
	for name, c := range map[string]struct {
		actor, id string
		role      accounts.Role
		status    accounts.Status
		want      error
		event     string
		ends      bool
	}{
		"accepts a waiting account":     {"ada", "will", "", accounts.Active, nil, "account.accepted", false},
		"makes an admin":                {"ada", "uma", accounts.Admin, "", nil, "account.role", false},
		"takes an admin's role away":    {"ada", "alan", accounts.User, "", nil, "account.role", false},
		"turns an account off":          {"ada", "uma", "", accounts.Off, nil, "account.off", true},
		"turns an SSO account off":      {"ada", "sam", "", accounts.Off, nil, "account.off", true},
		"leaves what is already so":     {"ada", "uma", accounts.User, accounts.Active, nil, "", false},
		"not your own":                  {"ada", "ada", accounts.User, "", accounts.ErrSelf, "", false},
		"not the role of an SSO person": {"ada", "sam", accounts.Admin, "", accounts.ErrSSORole, "", false},
		"not as a user":                 {"uma", "will", "", accounts.Active, accounts.ErrNotAdmin, "", false},
		"not an unknown account":        {"ada", "nobody", "", accounts.Off, accounts.ErrNotFound, "", false},
		"not an unknown role":           {"ada", "uma", "teacher", "", accounts.ErrInvalid, "", false},
		"not back to waiting":           {"ada", "uma", "", accounts.Waiting, accounts.ErrInvalid, "", false},
		"not nothing":                   {"ada", "uma", "", "", accounts.ErrInvalid, "", false},
		"an admin the store has not":    {"from-env", "will", "", accounts.Active, nil, "account.accepted", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			before, _ := f.store.Get(ctx, c.id)
			got, err := f.m.Change(ctx, c.actor, c.id, c.role, c.status)
			if !errors.Is(err, c.want) {
				t.Fatalf("Change = %v; want %v", err, c.want)
			}
			after, _ := f.store.Get(ctx, c.id)
			if err != nil {
				if after != before {
					t.Errorf("a refused change still changed %+v to %+v", before, after)
				}
			} else if got != after {
				t.Errorf("answered %+v; the store has %+v", got, after)
			}
			if c.role != "" && err == nil && after.Role != c.role || c.status != "" && err == nil && after.Status != c.status {
				t.Errorf("account = %+v", after)
			}
			if c.event == "" && len(f.trail.events) > 0 || c.event != "" && (len(f.trail.events) != 1 || f.trail.events[0].Type != c.event || f.trail.events[0].UserID != c.actor) {
				t.Errorf("trail = %+v; want %q", f.trail.events, c.event)
			}
			if c.ends != (len(f.ended) == 1) {
				t.Errorf("sessions ended = %v", f.ended)
			}
		})
	}
}

func TestADemotedAdminLosesTheirPowerAtOnce(t *testing.T) {
	f := newFixture(t)
	if _, err := f.m.Change(ctx, "ada", "alan", accounts.User, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.m.Delete(ctx, "alan", "ada"); !errors.Is(err, accounts.ErrNotAdmin) {
		t.Errorf("Delete = %v; want ErrNotAdmin", err)
	}
	if err := f.m.SetRegistrationOpen(ctx, "alan", false); !errors.Is(err, accounts.ErrNotAdmin) {
		t.Errorf("SetRegistrationOpen = %v; want ErrNotAdmin", err)
	}
}

func TestDelete(t *testing.T) {
	f := newFixture(t)
	if err := f.m.Delete(ctx, "ada", "ada"); !errors.Is(err, accounts.ErrSelf) {
		t.Errorf("your own = %v; want ErrSelf", err)
	}
	if err := f.m.Delete(ctx, "ada", "will"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Get(ctx, "will"); !errors.Is(err, accounts.ErrNotFound) || len(f.ended) != 1 {
		t.Errorf("after Delete: %v, sessions ended %v", err, f.ended)
	}
}

func TestMaySignIn(t *testing.T) {
	for status, want := range map[accounts.Status]error{accounts.Active: nil, accounts.Waiting: accounts.ErrWaiting, accounts.Off: accounts.ErrOff, "": accounts.ErrOff} {
		if err := accounts.MaySignIn(status); !errors.Is(err, want) {
			t.Errorf("MaySignIn(%q) = %v; want %v", status, err, want)
		}
	}
}

func TestHandler(t *testing.T) {
	f := newFixture(t)
	h := f.m.Handler("/api/accounts", func(r *http.Request) string { return "ada" })
	ask := func(method, path, body string) (int, map[string]any) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		var said map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &said)
		return w.Code, said
	}
	code, o := ask("GET", "/api/accounts", "")
	if code != 200 || o["me"] != "ada" || o["open"] != true || o["sso"] != false || o["waiting"] != 1.0 || len(o["accounts"].([]any)) != 5 {
		t.Errorf("GET = %d %v", code, o)
	}
	if code, o := ask("PUT", "/api/accounts/registration", `{"open":false}`); code != 200 || o["open"] != false {
		t.Errorf("PUT registration = %d %v", code, o)
	}
	if code, a := ask("PATCH", "/api/accounts/will", `{"status":"active"}`); code != 200 || a["status"] != "active" || a["login"] != "will" {
		t.Errorf("PATCH = %d %v", code, a)
	}
	if code, _ := ask("DELETE", "/api/accounts/uma", ""); code != 204 {
		t.Errorf("DELETE = %d", code)
	}
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"PUT", "/api/accounts/registration", `{}`, 400}, {"PUT", "/api/accounts/registration", `no`, 400},
		{"PATCH", "/api/accounts/will", `{"rank":1}`, 400}, {"PATCH", "/api/accounts/will", `{}`, 400},
		{"PATCH", "/api/accounts/sam", `{"role":"admin"}`, 409}, {"PATCH", "/api/accounts/ada", `{"role":"user"}`, 409},
		{"DELETE", "/api/accounts/uma", "", 404}, {"DELETE", "/api/accounts", "", 405}, {"POST", "/api/accounts", "", 405},
		{"GET", "/api/accounts/will", "", 405},
	} {
		if code, said := ask(c.method, c.path, c.body); code != c.want || said["error"] == "" {
			t.Errorf("%s %s %s = %d %v; want %d", c.method, c.path, c.body, code, said, c.want)
		}
	}
	f.store.Fail = errors.New("secret detail")
	for _, c := range [][3]string{{"GET", "/api/accounts", ""}, {"PUT", "/api/accounts/registration", `{"open":true}`}, {"PATCH", "/api/accounts/will", `{"status":"off"}`}} {
		if code, said := ask(c[0], c[1], c[2]); code != 500 || strings.Contains(said["error"].(string), "secret") {
			t.Errorf("%s with a broken store = %d %v", c[0], code, said)
		}
	}
}

func TestAnEmptyListIsNotNull(t *testing.T) {
	o, err := accounts.New(accounts.Config{Store: &accountstest.Memory{}}).Overview(ctx, "")
	if b, _ := json.Marshal(o); err != nil || !strings.Contains(string(b), `"accounts":[]`) {
		t.Errorf("Overview = %s, %v", b, err)
	}
}
