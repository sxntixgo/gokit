package accounts

// These tests are inside the package to make hashing quick and to move the clock.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/setup"
)

func TestMain(m *testing.M) {
	hashCost = 2
	m.Run()
}

// table is the smallest LocalStore; accountstest.Memory would import this package back.
type table struct {
	rows     map[string]Account
	hashes   map[string]string
	subjects map[string]string
	closed   bool
	linkErr  error // what Link returns, when set
}

func (s *table) List(context.Context) (list []Account, _ error) {
	for _, a := range s.rows {
		list = append(list, a)
	}
	return list, nil
}
func (s *table) Get(_ context.Context, id string) (Account, error) {
	if a, ok := s.rows[id]; ok {
		return a, nil
	}
	return Account{}, ErrNotFound
}
func (s *table) SetRole(_ context.Context, id string, r Role) error {
	a := s.rows[id]
	a.Role = r
	s.rows[id] = a
	return nil
}
func (s *table) SetStatus(_ context.Context, id string, st Status) error {
	a := s.rows[id]
	a.Status = st
	s.rows[id] = a
	return nil
}
func (s *table) Delete(_ context.Context, id string) error              { delete(s.rows, id); return nil }
func (s *table) RegistrationOpen(context.Context) (bool, error)         { return !s.closed, nil }
func (s *table) SetRegistrationOpen(_ context.Context, open bool) error { s.closed = !open; return nil }
func (s *table) ByLogin(_ context.Context, login string) (Account, string, error) {
	for id, a := range s.rows {
		if a.Login == login {
			return a, s.hashes[id], nil
		}
	}
	return Account{}, "", ErrNotFound
}
func (s *table) Create(ctx context.Context, a Account, hash string) error {
	if _, _, err := s.ByLogin(ctx, a.Login); err == nil {
		return ErrTaken
	}
	s.rows[a.ID], s.hashes[a.ID] = a, hash
	return nil
}
func (s *table) CreateFirstAdmin(ctx context.Context, a Account, hash string) error {
	return s.Create(ctx, a, hash)
}
func (s *table) BySubject(ctx context.Context, subject string) (Account, error) {
	if id, ok := s.subjects[subject]; ok {
		return s.Get(ctx, id)
	}
	return Account{}, ErrNotFound
}
func (s *table) ByEmail(_ context.Context, email string) (Account, error) {
	for _, a := range s.rows {
		if email != "" && a.Email == email {
			return a, nil
		}
	}
	return Account{}, ErrNotFound
}
func (s *table) Link(_ context.Context, subject, id, email string) error {
	if s.linkErr != nil {
		return s.linkErr
	}
	a, ok := s.rows[id]
	if !ok {
		return ErrNotFound
	}
	if s.subjects == nil {
		s.subjects = map[string]string{}
	}
	s.subjects[subject] = id
	if email != "" {
		for oid, o := range s.rows {
			if o.Email == email {
				o.Email = ""
				s.rows[oid] = o
			}
		}
		a.Email = email
	}
	s.rows[id] = a
	return nil
}

func newLocal() (*Local, *table, *bool, *time.Time) {
	store, sso, now := &table{rows: map[string]Account{}, hashes: map[string]string{}}, new(bool), time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	l := NewLocal(New(Config{Store: store, SSO: func() bool { return *sso }}))
	l.now = func() time.Time { return now }
	return l, store, sso, &now
}

const good = "correct horse battery"

func TestRegisterThenWaitThenSignIn(t *testing.T) {
	ctx, l, store := context.Background(), *new(*Local), *new(*table)
	l, store, _, _ = newLocal()
	a, err := l.Register(ctx, "  Will ", good, "ip")
	if err != nil || a.Login != "will" || a.Role != User || a.Status != Waiting {
		t.Fatalf("Register = %+v, %v", a, err)
	}
	if strings.Contains(store.hashes[a.ID], good) || !strings.HasPrefix(store.hashes[a.ID], hashName) {
		t.Errorf("stored %q", store.hashes[a.ID])
	}
	if _, err := l.SignIn(ctx, "will", good, "ip"); !errors.Is(err, ErrWaiting) {
		t.Errorf("before an admin accepts = %v; want ErrWaiting", err)
	}
	if _, err := l.SignIn(ctx, "will", "wrong password", "ip"); !errors.Is(err, ErrWrong) {
		t.Errorf("a wrong password must not tell that the account waits: %v", err)
	}
	_ = store.SetStatus(ctx, a.ID, Active)
	if got, err := l.SignIn(ctx, "WILL", good, "ip"); err != nil || got.ID != a.ID {
		t.Errorf("accepted = %+v, %v", got, err)
	}
	_ = store.SetStatus(ctx, a.ID, Off)
	if _, err := l.SignIn(ctx, "will", good, "ip"); !errors.Is(err, ErrOff) {
		t.Errorf("turned off = %v; want ErrOff", err)
	}
}

func TestRegisterRefuses(t *testing.T) {
	ctx := context.Background()
	l, store, sso, _ := newLocal()
	if _, err := l.Register(ctx, "uma", good, "ip"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		login, password string
		want            error
	}{
		{"uma", good, ErrTaken}, {"UMA", good, ErrTaken}, {"x", good, ErrLogin}, {"a b", good, ErrLogin}, {"<b>hi", good, ErrLogin},
		{strings.Repeat("a", 65), good, ErrLogin}, {"new", "short", ErrPassword}, {"new", strings.Repeat("a", 1025), ErrPassword},
	} {
		if _, err := l.Register(ctx, c.login, c.password, "ip"); !errors.Is(err, c.want) {
			t.Errorf("Register(%.10q) = %v; want %v", c.login, err, c.want)
		}
	}
	store.closed = true
	if _, err := l.Register(ctx, "new", good, "ip"); !errors.Is(err, ErrClosed) {
		t.Errorf("closed = %v", err)
	}
	store.closed, *sso = false, true
	if _, err := l.Register(ctx, "new", good, "ip"); !errors.Is(err, ErrClosedBySSO) {
		t.Errorf("with SSO = %v", err)
	}
}

func TestSignInLimitsTries(t *testing.T) {
	ctx := context.Background()
	l, _, _, now := newLocal()
	for i := range maxTries {
		if _, err := l.SignIn(ctx, "nobody", good, "1.2.3.4"); !errors.Is(err, ErrWrong) {
			t.Fatalf("try %d = %v; want ErrWrong", i, err)
		}
	}
	if _, err := l.SignIn(ctx, "nobody", good, "1.2.3.4"); !errors.Is(err, ErrTooMany) {
		t.Errorf("one more = %v; want ErrTooMany", err)
	}
	if _, err := l.SignIn(ctx, "nobody", good, "5.6.7.8"); !errors.Is(err, ErrWrong) {
		t.Errorf("another address = %v; want ErrWrong", err)
	}
	*now = now.Add(triesLast + time.Second)
	if _, err := l.SignIn(ctx, "nobody", good, "1.2.3.4"); !errors.Is(err, ErrWrong) {
		t.Errorf("later = %v; want ErrWrong", err)
	}
}

func TestFromSSO(t *testing.T) {
	ctx := context.Background()
	l, store, _, _ := newLocal()
	waiting, err := l.Register(ctx, "sam", good, "ip")
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.FromSSO(ctx, SSOUser{Subject: "sub-1", Login: "Sam", Name: "Sam S"}, User)
	if err != nil || a.ID != "sub-1" || a.Login != "sam" || !a.SSO || a.Status != Active {
		t.Fatalf("first sign-in = %+v, %v", a, err)
	}
	if _, ok := store.rows[waiting.ID]; ok {
		t.Error("the registration that waited is still there")
	}
	if _, err := l.SignIn(ctx, "sam", good, "ip"); !errors.Is(err, ErrWrong) {
		t.Errorf("the waiting account's password opens the SSO one: %v", err)
	}
	if a, err := l.FromSSO(ctx, SSOUser{Subject: "sub-1", Login: "sam", Name: ""}, Admin); err != nil || a.Role != Admin || store.rows["sub-1"].Role != Admin {
		t.Errorf("a new group = %+v, %v", a, err)
	}
	if a, err := l.FromSSO(ctx, SSOUser{Subject: "sub-1", Login: "sam", Name: ""}, "teacher"); err != nil || a.Role != User {
		t.Errorf("an unknown role = %+v, %v; want a user", a, err)
	}
	_ = store.SetStatus(ctx, "sub-1", Off)
	if _, err := l.FromSSO(ctx, SSOUser{Subject: "sub-1", Login: "sam", Name: ""}, User); !errors.Is(err, ErrOff) {
		t.Errorf("turned off = %v; want ErrOff", err)
	}
	active, _ := l.Register(ctx, "uma", good, "ip")
	_ = store.SetStatus(ctx, active.ID, Active)
	if a, err := l.FromSSO(ctx, SSOUser{Subject: "sub-2", Login: "uma", Name: ""}, User); err != nil || a.Login != "sub-2" || store.rows[active.ID].Login != "uma" {
		t.Errorf("a name in use = %+v, %v; the password account keeps it", a, err)
	}
	if a, err := l.FromSSO(ctx, SSOUser{Subject: "sub-3", Login: "", Name: ""}, User); err != nil || a.Login != "sub-3" {
		t.Errorf("no name = %+v, %v", a, err)
	}
}

func TestFromSSOLinksByVerifiedEmail(t *testing.T) {
	ctx := context.Background()
	l, store, _, _ := newLocal()

	// An account from before links were kept: its id is the old provider's subject.
	_ = store.Create(ctx, Account{ID: "old-sub", Login: "sam", Role: User, Status: Active, SSO: true}, "")
	a, err := l.FromSSO(ctx, SSOUser{Subject: "old-sub", Email: "Sam@Example.com", Login: "sam"}, User)
	if err != nil || a.ID != "old-sub" || a.Email != "sam@example.com" || store.subjects["old-sub"] != "old-sub" {
		t.Fatalf("old account = %+v, %v; want it linked, with its e-mail recorded", a, err)
	}
	// A new provider: another subject, the same verified e-mail, the same account.
	a, err = l.FromSSO(ctx, SSOUser{Subject: "new-sub", Email: "sam@example.com", Login: "samuel"}, Admin)
	if err != nil || a.ID != "old-sub" || a.Login != "sam" || a.Role != Admin || store.subjects["new-sub"] != "old-sub" {
		t.Fatalf("new provider = %+v, %v; want the same account, now admin", a, err)
	}
	if len(store.rows) != 1 {
		t.Errorf("%d accounts; want 1", len(store.rows))
	}
	// Signing in again changes nothing.
	if a, err := l.FromSSO(ctx, SSOUser{Subject: "new-sub", Email: "sam@example.com"}, Admin); err != nil || a.ID != "old-sub" {
		t.Errorf("again = %+v, %v", a, err)
	}

	// A user name never matches: same login, no e-mail, another subject → a new account.
	a, err = l.FromSSO(ctx, SSOUser{Subject: "other-sub", Login: "sam"}, User)
	if err != nil || a.ID != "other-sub" || a.Login != "other-sub" {
		t.Errorf("same user name = %+v, %v; want a new account under its subject", a, err)
	}

	// A registration nobody accepted is never somebody's account, even with the e-mail.
	_ = store.Create(ctx, Account{ID: "local-w", Login: "wes", Email: "wes@example.com", Status: Waiting}, "h")
	if a, err := l.FromSSO(ctx, SSOUser{Subject: "wes-sub", Email: "wes@example.com", Login: "wes"}, User); err != nil || a.ID != "wes-sub" {
		t.Errorf("waiting = %+v, %v; want a new account", a, err)
	}
	if _, ok := store.rows["local-w"]; ok {
		t.Error("the waiting registration under the same login is still there")
	}

	// A turned-off account stays off whichever way it is found.
	_ = store.SetStatus(ctx, "old-sub", Off)
	if _, err := l.FromSSO(ctx, SSOUser{Subject: "third-sub", Email: "sam@example.com"}, User); !errors.Is(err, ErrOff) {
		t.Errorf("off, by e-mail = %v; want ErrOff", err)
	}

	// The e-mail follows the provider: given to another account now, the old one loses it.
	_ = store.SetStatus(ctx, "old-sub", Active)
	if _, err := l.FromSSO(ctx, SSOUser{Subject: "other-sub", Email: "sam@example.com"}, User); err != nil {
		t.Fatal(err)
	}
	if store.rows["old-sub"].Email != "" || store.rows["other-sub"].Email != "sam@example.com" {
		t.Errorf("e-mails = %q, %q", store.rows["old-sub"].Email, store.rows["other-sub"].Email)
	}
}

func TestFromSSOStoreErrors(t *testing.T) {
	ctx := context.Background()
	l, store, _, _ := newLocal()
	store.linkErr = errors.New("disk full")
	if _, err := l.FromSSO(ctx, SSOUser{Subject: "s1", Email: "a@example.com"}, User); err == nil {
		t.Error("a new account whose link failed signed in")
	}
	_ = store.Create(ctx, Account{ID: "s2", Login: "b", Status: Active, SSO: true}, "")
	if _, err := l.FromSSO(ctx, SSOUser{Subject: "s2", Email: "b@example.com"}, User); err == nil {
		t.Error("an account whose link failed signed in")
	}
}

func TestSetup(t *testing.T) {
	ctx := context.Background()
	l, store, sso, _ := newLocal()
	c := l.Setup()
	*sso = true
	if need, err := c.Needed(ctx); need || err != nil {
		t.Errorf("with SSO: needed = %v, %v", need, err)
	}
	*sso = false
	if need, err := c.Needed(ctx); !need || err != nil {
		t.Errorf("empty: needed = %v, %v", need, err)
	}
	var bad *setup.InputError
	if _, err := c.Create(ctx, setup.Input{Login: "ada", Password: "short"}); !errors.As(err, &bad) {
		t.Errorf("a short password = %v; want an InputError", err)
	}
	id, err := c.Create(ctx, setup.Input{Login: "ada", Password: good})
	if err != nil || store.rows[id].Role != Admin || store.rows[id].Status != Active {
		t.Errorf("Create = %q, %v", id, err)
	}
	if need, err := c.Needed(ctx); need || err != nil {
		t.Errorf("afterwards: needed = %v, %v", need, err)
	}
	if _, err := c.Create(ctx, setup.Input{Login: "ada", Password: good}); !errors.As(err, &bad) {
		t.Errorf("a name in use = %v; want an InputError", err)
	}
}

func TestCheckPassword(t *testing.T) {
	h, err := HashPassword(good)
	if err != nil || !CheckPassword(h, good) || CheckPassword(h, good+" ") {
		t.Errorf("hash %q, %v", h, err)
	}
	if again, _ := HashPassword(good); again == h {
		t.Error("two hashes of one password are the same: no salt")
	}
	for _, bad := range []string{"", good, "a$b$c$d", "pbkdf2-sha256$0$AA$AA", "pbkdf2-sha256$99999999999$AA$AA", "pbkdf2-sha256$2$!$AA", "pbkdf2-sha256$2$AA$!", "pbkdf2-sha256$2$AA$AA"} {
		if CheckPassword(bad, good) || CheckPassword(bad, "") {
			t.Errorf("%q matches", bad)
		}
	}
}
