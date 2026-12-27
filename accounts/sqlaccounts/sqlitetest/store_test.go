// Package sqlitetest runs sqlaccounts against a real SQLite.
package sqlitetest

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/sxntixgo/gokit/accounts"
	"github.com/sxntixgo/gokit/accounts/accountstest"
	"github.com/sxntixgo/gokit/accounts/sqlaccounts"
)

func open(t *testing.T) *sql.DB {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestConformance(t *testing.T) {
	accountstest.LocalConformance(t, func(t *testing.T) accounts.LocalStore {
		db := open(t)
		for range 2 { // running it again changes nothing
			if _, err := db.Exec(sqlaccounts.Schema("accounts")); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := db.Exec(sqlaccounts.SchemaSSO("accounts")); err != nil {
			t.Fatal(err)
		}
		return sqlaccounts.New(db, "accounts")
	})
}

func TestADatabaseErrorIsNotNotFound(t *testing.T) {
	s, ctx := sqlaccounts.New(open(t), "accounts"), context.Background() // no tables
	_, listErr := s.List(ctx)
	_, getErr := s.Get(ctx, "x")
	_, openErr := s.RegistrationOpen(ctx)
	for what, err := range map[string]error{"List": listErr, "Get": getErr, "RegistrationOpen": openErr,
		"SetRole": s.SetRole(ctx, "x", accounts.User), "Create": s.Create(ctx, accounts.Account{}, ""),
		"CreateFirstAdmin": s.CreateFirstAdmin(ctx, accounts.Account{}, ""), "SetRegistrationOpen": s.SetRegistrationOpen(ctx, true)} {
		if err == nil || err == accounts.ErrNotFound || err == accounts.ErrTaken {
			t.Errorf("%s = %v; want the database's error", what, err)
		}
	}
}

func TestATableNameIsChecked(t *testing.T) {
	for _, name := range []string{"", "a b", "x;drop", "Users", "1a"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("table %q was taken", name)
				}
			}()
			sqlaccounts.Schema(name)
		}()
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("table %q was taken by SchemaSSO", name)
				}
			}()
			sqlaccounts.SchemaSSO(name)
		}()
	}
}
