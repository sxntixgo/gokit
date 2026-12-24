package sqlsso

import (
	"database/sql"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/sxntixgo/gokit/session/sqlstore"
	"github.com/sxntixgo/gokit/ssoconfig"
	"github.com/sxntixgo/gokit/ssoconfig/ssotest"
)

// TestSQLSSOConformance runs the store contract ssotest defines against this
// package, with the stub driver made stateful: Exec replaces the replayed
// row, QueryRow returns it. That exercises Store.Save → Store.Load end to end
// (sealing included) without a SQLite dependency; apps run the same suite
// against their real database in their own tests.
var conformanceSeq atomic.Uint64

func TestSQLSSOConformance(t *testing.T) {
	ssotest.Conformance(t, func() ssoconfig.Store {
		name := fmt.Sprintf("conformance-%d", conformanceSeq.Add(1))
		fakesMu.Lock()
		fakes[name] = &fake{stateful: true}
		fakesMu.Unlock()

		db, err := sql.Open("sqlsso-fake", dsnPrefix+name) // driver registered in store_test.go
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })

		sealer, err := ssoconfig.NewSealer([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		return New(db, sqlstore.Postgres, "sso_settings", sealer)
	})
}
