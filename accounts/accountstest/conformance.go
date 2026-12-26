// Package accountstest checks implementations of accounts.Store and
// accounts.LocalStore against what the accounts package expects.
package accountstest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/accounts"
	"github.com/sxntixgo/gokit/setup"
)

// Conformance runs the Store contract. newStore returns a store that holds
// exactly two accounts, made in this order: an active admin and a waiting user.
func Conformance(t *testing.T, newStore func(t *testing.T) (store accounts.Store, admin, waiting string)) {
	t.Helper()
	ctx := context.Background()

	t.Run("lists the oldest first", func(t *testing.T) {
		s, admin, waiting := newStore(t)
		list, err := s.List(ctx)
		if err != nil || len(list) != 2 {
			t.Fatalf("List = %d accounts, %v; want 2", len(list), err)
		}
		if list[0].ID != admin || list[1].ID != waiting {
			t.Errorf("order = %s, %s; want %s, %s", list[0].ID, list[1].ID, admin, waiting)
		}
		if a := list[0]; a.Role != accounts.Admin || a.Status != accounts.Active || a.Login == "" || a.Created.IsZero() {
			t.Errorf("admin = %+v", a)
		}
		if a := list[1]; a.Role != accounts.User || a.Status != accounts.Waiting {
			t.Errorf("waiting = %+v", a)
		}
		one, err := s.Get(ctx, waiting)
		if err != nil || one.ID != waiting || one.Login != list[1].Login {
			t.Errorf("Get = %+v, %v", one, err)
		}
	})
	t.Run("sets role and status", func(t *testing.T) {
		s, _, waiting := newStore(t)
		for _, status := range []accounts.Status{accounts.Active, accounts.Off, accounts.Active} {
			must(t, s.SetStatus(ctx, waiting, status))
			if a, err := s.Get(ctx, waiting); err != nil || a.Status != status || a.Role != accounts.User {
				t.Errorf("after SetStatus(%s): %+v, %v", status, a, err)
			}
		}
		for _, role := range []accounts.Role{accounts.Admin, accounts.User} {
			must(t, s.SetRole(ctx, waiting, role))
			if a, err := s.Get(ctx, waiting); err != nil || a.Role != role || a.Status != accounts.Active {
				t.Errorf("after SetRole(%s): %+v, %v", role, a, err)
			}
		}
	})
	t.Run("deletes one", func(t *testing.T) {
		s, admin, waiting := newStore(t)
		must(t, s.Delete(ctx, waiting))
		if _, err := s.Get(ctx, waiting); !errors.Is(err, accounts.ErrNotFound) {
			t.Errorf("Get after Delete = %v; want ErrNotFound", err)
		}
		if _, err := s.Get(ctx, admin); err != nil {
			t.Errorf("the other account is gone too: %v", err)
		}
	})
	t.Run("says when there is no such account", func(t *testing.T) {
		s, _, waiting := newStore(t)
		must(t, s.Delete(ctx, waiting))
		for _, id := range []string{waiting, "", "no such id"} {
			_, err := s.Get(ctx, id)
			for what, err := range map[string]error{"Get": err, "SetRole": s.SetRole(ctx, id, accounts.Admin),
				"SetStatus": s.SetStatus(ctx, id, accounts.Off), "Delete": s.Delete(ctx, id)} {
				if !errors.Is(err, accounts.ErrNotFound) {
					t.Errorf("%s(%q) = %v; want ErrNotFound", what, id, err)
				}
			}
		}
	})
	t.Run("keeps the registration switch", func(t *testing.T) {
		s, _, _ := newStore(t)
		if open, err := s.RegistrationOpen(ctx); err != nil || !open {
			t.Errorf("before anybody saved: %v, %v; want open", open, err)
		}
		for _, want := range []bool{false, true, false} {
			must(t, s.SetRegistrationOpen(ctx, want))
			if open, err := s.RegistrationOpen(ctx); err != nil || open != want {
				t.Errorf("RegistrationOpen = %v, %v; want %v", open, err, want)
			}
		}
	})
}

// LocalConformance runs both contracts on a store that starts empty.
func LocalConformance(t *testing.T, newStore func(t *testing.T) accounts.LocalStore) {
	t.Helper()
	ctx := context.Background()
	born := time.Date(2026, 5, 4, 3, 2, 1, 0, time.UTC)
	admin := accounts.Account{ID: "id-1", Login: "ada", Name: "Ada", Role: accounts.Admin, Status: accounts.Active, Created: born}
	waiting := accounts.Account{ID: "id-2", Login: "bob@example.com", Role: accounts.User, Status: accounts.Waiting, Created: born.Add(time.Hour)}

	Conformance(t, func(t *testing.T) (accounts.Store, string, string) {
		s := newStore(t)
		must(t, s.CreateFirstAdmin(ctx, admin, "hash-1"))
		must(t, s.Create(ctx, waiting, "hash-2"))
		return s, admin.ID, waiting.ID
	})
	t.Run("finds an account by login, with its hash", func(t *testing.T) {
		s := newStore(t)
		must(t, s.Create(ctx, admin, "hash-1"))
		a, hash, err := s.ByLogin(ctx, "ada")
		if err != nil || hash != "hash-1" || a != admin {
			t.Errorf("ByLogin = %+v, %q, %v; want %+v", a, hash, err, admin)
		}
		if _, _, err := s.ByLogin(ctx, "nobody"); !errors.Is(err, accounts.ErrNotFound) {
			t.Errorf("unknown login = %v; want ErrNotFound", err)
		}
	})
	t.Run("refuses a login or id twice", func(t *testing.T) {
		s := newStore(t)
		must(t, s.Create(ctx, admin, "hash-1"))
		sameLogin, sameID := waiting, waiting
		sameLogin.Login, sameID.ID = admin.Login, admin.ID
		for _, a := range []accounts.Account{sameLogin, sameID} {
			if err := s.Create(ctx, a, "x"); !errors.Is(err, accounts.ErrTaken) {
				t.Errorf("Create(%s, %s) = %v; want ErrTaken", a.ID, a.Login, err)
			}
		}
		if _, hash, _ := s.ByLogin(ctx, "ada"); hash != "hash-1" {
			t.Errorf("the first account's hash is now %q", hash)
		}
	})
	t.Run("makes one first admin", func(t *testing.T) {
		s := newStore(t)
		sso := accounts.Account{ID: "sub", Login: "sam", Role: accounts.Admin, Status: accounts.Active, SSO: true, Created: born}
		must(t, s.Create(ctx, sso, "")) // has no password, so it can't be the way in without SSO
		clash := admin
		clash.Login = "sam"
		if err := s.CreateFirstAdmin(ctx, clash, "h"); !errors.Is(err, accounts.ErrTaken) {
			t.Errorf("with a login in use = %v; want ErrTaken", err)
		}
		must(t, s.CreateFirstAdmin(ctx, admin, "hash-1"))
		second := admin
		second.ID, second.Login = "id-9", "eve"
		if err := s.CreateFirstAdmin(ctx, second, "h"); !errors.Is(err, setup.ErrDone) {
			t.Errorf("a second first admin = %v; want setup.ErrDone", err)
		}
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
