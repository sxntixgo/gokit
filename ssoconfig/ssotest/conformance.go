// Package ssotest holds the conformance suite every ssoconfig.Store must
// pass — the load/save semantics a Manager relies on, independent of where
// the settings live. Run it in your app's tests, against your real database:
//
//	func TestSSOStore(t *testing.T) {
//	    ssotest.Conformance(t, func() ssoconfig.Store {
//	        db := newTestDB(t) // migrate with sqlsso.Schema first
//	        sealer, err := ssoconfig.NewSealer(testAppSecret)
//	        if err != nil { t.Fatal(err) }
//	        return sqlsso.New(db, sqlstore.Postgres, "sso_settings", sealer)
//	    })
//	}
//
// The suite keeps fresh stores (newStore is called per subtest), second-
// precision timestamps and portable assertions so it runs unchanged against
// Postgres, SQLite and in-memory fakes. Sealing itself is below this contract
// — a Store may store plaintext (ssoconfig's job) or seal transparently
// (sqlsso's); either way Load must hand back what Save received.
package ssotest

import (
	"context"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/ssoconfig"
)

// Conformance runs the store contract against implementations made by
// newStore, one fresh store per subtest so cases never share a row.
func Conformance(t *testing.T, newStore func() ssoconfig.Store) {
	t.Helper()
	ctx := context.Background()

	t.Run("never saved is not an error", func(t *testing.T) {
		st := newStore()
		got, found, err := st.Load(ctx)
		if err != nil || found {
			t.Fatalf("Load on a fresh store = %v, %v; want false, no error", found, err)
		}
		if got.Enabled || got.Issuer != "" || got.ClientID != "" || got.ClientSecret != "" {
			t.Errorf("Load on a fresh store returned settings %+v alongside found=false", got)
		}
	})

	t.Run("round trip returns what was saved", func(t *testing.T) {
		st := newStore()
		want := sampleSettings()
		if err := st.Save(ctx, want); err != nil {
			t.Fatalf("Save: %v", err)
		}
		got, found, err := st.Load(ctx)
		if err != nil || !found {
			t.Fatalf("Load = %v, %v", found, err)
		}
		// Second precision is the contract (SQLite stores unix seconds).
		want.UpdatedAt = want.UpdatedAt.UTC().Truncate(time.Second)
		got.UpdatedAt = got.UpdatedAt.UTC().Truncate(time.Second)
		if got.Enabled != want.Enabled || got.Issuer != want.Issuer ||
			got.ClientID != want.ClientID || got.ClientSecret != want.ClientSecret ||
			got.ButtonLabel != want.ButtonLabel || !equalStrings(got.Scopes, want.Scopes) ||
			!got.UpdatedAt.Equal(want.UpdatedAt) || got.UpdatedBy != want.UpdatedBy {
			t.Errorf("round trip =\n%+v\nwant\n%+v", got, want)
		}
	})

	t.Run("save replaces the row", func(t *testing.T) {
		st := newStore()
		first := sampleSettings()
		if err := st.Save(ctx, first); err != nil {
			t.Fatalf("first Save: %v", err)
		}
		second := first
		second.Issuer = "https://idp.replaced.example"
		second.ClientSecret = "" // dropped secret must round-trip as absent too
		if err := st.Save(ctx, second); err != nil {
			t.Fatalf("second Save: %v", err)
		}
		got, found, err := st.Load(ctx)
		if err != nil || !found {
			t.Fatalf("Load = %v, %v", found, err)
		}
		if got.Issuer != second.Issuer || got.ClientSecret != "" {
			t.Errorf("after replace: issuer=%q secret set=%v; want the new row only", got.Issuer, got.ClientSecret != "")
		}
	})

	t.Run("no scopes round trips empty", func(t *testing.T) {
		st := newStore()
		s := sampleSettings()
		s.Scopes = nil
		if err := st.Save(ctx, s); err != nil {
			t.Fatal(err)
		}
		got, _, err := st.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Scopes) != 0 {
			t.Errorf("Scopes = %v, want none", got.Scopes)
		}
	})
}

// sampleSettings is one full configuration with a whole-second UpdatedAt (the
// precision every dialect can store).
func sampleSettings() ssoconfig.Settings {
	return ssoconfig.Settings{
		Enabled: true, Issuer: "https://idp.example.com/realms/main",
		ClientID: "myapp", ClientSecret: "confidential-value", ButtonLabel: "Company SSO",
		Scopes:    []string{"openid", "email", "profile"},
		UpdatedAt: time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC), UpdatedBy: "admin-1",
	}
}

func equalStrings(a, b []string) bool {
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
