package sqlsso

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/session/sqlstore"
	"github.com/sxntixgo/gokit/ssoconfig"
)

// A minimal stub driver: records what the Store executes and replays canned
// rows. Enough to pin the SQL contract (upsert shape, placeholders, sealing)
// without pulling a SQLite dependency into this module; ssoconfig/ssotest
// covers the same contract against a real database in the app's own tests.

const dsnPrefix = "sqlsso-fake:"

type fakeConn struct{ dsn string }

var (
	fakesMu sync.Mutex
	fakes   = map[string]*fake{}
)

func getFake(name string) *fake {
	fakesMu.Lock()
	defer fakesMu.Unlock()
	return fakes[name]
}

type fake struct {
	mu       sync.Mutex
	queries  []string
	args     [][]driver.Value
	rows     [][]driver.Value // replayed by QueryRow; nil means "no rows"
	execErr  error            // forces Save to fail
	queryErr error            // forces Load to fail
	stateful bool             // Exec replaces rows: a tiny in-memory table for conformance
}

func (f *fake) record(q string, args []driver.NamedValue) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, q)
	vals := make([]driver.Value, len(args))
	for i, a := range args {
		vals[i] = a.Value
	}
	f.args = append(f.args, vals)
	if f.stateful && !strings.HasPrefix(strings.ToUpper(q), "SELECT") {
		// Upsert semantics: the single row becomes these values (argument
		// order is exactly the column list, which is what makes this work).
		f.rows = [][]driver.Value{vals}
	}
}

type fakeDriver struct{}

func (fakeDriver) Open(name string) (driver.Conn, error) {
	if !strings.HasPrefix(name, dsnPrefix) {
		return nil, errors.New("sqlsso test: unexpected dsn " + name)
	}
	short := strings.TrimPrefix(name, dsnPrefix)
	fakesMu.Lock()
	defer fakesMu.Unlock()
	f, ok := fakes[short]
	if !ok {
		f = &fake{}
		fakes[short] = f
	}
	return fakeConn{dsn: short}, nil
}

type fakeStmt struct {
	conn *fakeConn
	q    string
}

func (s fakeStmt) Close() error  { return nil }
func (s fakeStmt) NumInput() int { return -1 }

func (s fakeStmt) Exec(args []driver.Value) (driver.Result, error) {
	f := getFake(s.conn.dsn)
	if f.execErr != nil {
		return driver.RowsAffected(0), f.execErr
	}
	f.record(s.q, toNamed(args))
	return driver.RowsAffected(1), nil
}

func (s fakeStmt) Query(args []driver.Value) (driver.Rows, error) {
	f := getFake(s.conn.dsn)
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	f.record(s.q, toNamed(args))
	return &fakeRows{vals: f.rows}, nil
}

func toNamed(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, a := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: a}
	}
	return out
}

type fakeRows struct {
	cols []string
	vals [][]driver.Value
	pos  int
}

func (r *fakeRows) Columns() []string {
	if r.cols != nil {
		return r.cols
	}
	return strings.Split(columns, ", ")
}
func (r *fakeRows) Close() error { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.pos >= len(r.vals) {
		return io.EOF // what makes Load report found=false
	}
	copy(dest, r.vals[r.pos])
	r.pos++
	return nil
}

func init() { sql.Register("sqlsso-fake", fakeDriver{}) }

func (c fakeConn) Prepare(q string) (driver.Stmt, error) { return fakeStmt{conn: &c, q: q}, nil }
func (c fakeConn) Close() error                          { return nil }
func (c fakeConn) Begin() (driver.Tx, error)             { return nil, errors.New("no tx") }

// newFakeDB opens a stub-backed *sql.DB named after the test plus a suffix,
// so table-driven cases get independent fakes.
func newFakeDB(t *testing.T, suffix string) (*sql.DB, string) {
	t.Helper()
	name := strings.TrimPrefix(t.Name(), "Test") + suffix
	fakesMu.Lock() // register before use: sql.Open alone never reaches the driver
	if fakes[name] == nil {
		fakes[name] = &fake{}
	}
	fakesMu.Unlock()
	db, err := sql.Open("sqlsso-fake", dsnPrefix+name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, name
}

func testSealer(t *testing.T) *ssoconfig.Sealer {
	t.Helper()
	s, err := ssoconfig.NewSealer([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// -- tests --------------------------------------------------------------------

func TestSchemaPerDialect(t *testing.T) {
	pg := Schema(sqlstore.Postgres, "sso_settings")
	for _, want := range []string{"sso_settings", "boolean", "text", "timestamptz", "updated_by"} {
		if !strings.Contains(pg, want) {
			t.Errorf("postgres schema missing %q:\n%s", want, pg)
		}
	}
	if strings.Contains(pg, "$") || strings.Contains(pg, "?") {
		t.Errorf("schema must be plain DDL: %s", pg)
	}
	lite := Schema(sqlstore.SQLite, "sso_settings")
	for _, want := range []string{"sso_settings", "INTEGER"} { // unix seconds, like sqlstore's sessions table
		if !strings.Contains(lite, want) {
			t.Errorf("sqlite schema missing %q:\n%s", want, lite)
		}
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error(`Schema("audit; DROP TABLE users") must panic`)
			}
		}()
		Schema(sqlstore.Postgres, "audit; DROP TABLE users")
	}()
}

func TestSaveUpsertsSealedRow(t *testing.T) {
	for _, tc := range []struct {
		d        sqlstore.Dialect
		table    string
		phMarker string // "$1" for postgres placeholders, "?" for sqlite ones
	}{
		{sqlstore.Postgres, "sso_settings", "$"},
		{sqlstore.SQLite, "sso_settings", "?"},
	} {
		db, name := newFakeDB(t, tc.phMarker)
		sealer := testSealer(t)
		st := New(db, tc.d, tc.table, sealer)

		now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
		in := ssoconfig.Settings{
			Enabled: true, Issuer: "https://idp.example.com", ClientID: "myapp",
			ClientSecret: "sup3r-s3cret-value", ButtonLabel: "Company SSO",
			Scopes: []string{"openid", "email"}, UpdatedAt: now, UpdatedBy: "admin-1",
		}
		if err := st.Save(context.Background(), in); err != nil {
			t.Fatalf("%v Save: %v", tc.d, err)
		}

		f := getFake(name)
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.queries) != 1 {
			t.Fatalf("Save ran %d statements, want one upsert: %v", len(f.queries), f.queries)
		}
		q := f.queries[0]
		if !strings.Contains(q, "INSERT INTO") || !strings.Contains(q, "ON CONFLICT(id) DO UPDATE") {
			t.Errorf("Save is not a single-row upsert: %s", q)
		}
		if tc.d == sqlstore.Postgres && !strings.Contains(q, `$1`) {
			t.Errorf("postgres must use $n placeholders: %s", q)
		}
		if tc.d == sqlstore.SQLite && strings.Contains(q, "$1") {
			t.Errorf("sqlite must not use $n placeholders: %s", q)
		}

		args := f.args[0]
		// enabled, issuer, client_id, secret(sealed), label, scopes, updated_at, updated_by
		if len(args) != 8 {
			t.Fatalf("upsert args = %d (%v), want the 8 columns", len(args), args)
		}
		sealed, ok := args[3].(string)
		if !ok || !strings.HasPrefix(sealed, "v1:") {
			t.Errorf("stored secret = %v, want a v1: sealed value", args[3])
		}
		if strings.Contains(fmt.Sprint(args), in.ClientSecret) {
			t.Errorf("plaintext secret reached the driver: %v", args)
		}
		if scopes, ok := args[5].(string); !ok || scopes != "openid email" {
			t.Errorf("stored scopes = %v, want space-joined text", args[5])
		}
	}
}

func TestLoadRoundTripsThroughSealer(t *testing.T) {
	db, name := newFakeDB(t, "-load")
	sealer := testSealer(t)
	st := New(db, sqlstore.Postgres, "sso_settings", sealer)

	sealed, err := sealer.Seal("stored-secret")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC).UTC()
	f := getFake(name)
	f.mu.Lock()
	f.rows = [][]driver.Value{{true, "https://idp", "cid", sealed, "", "openid email profile", now, "admin"}}
	f.mu.Unlock()

	got, found, err := st.Load(context.Background())
	if err != nil || !found {
		t.Fatalf("Load = %v, %v", found, err)
	}
	if got.ClientSecret != "stored-secret" {
		t.Errorf("ClientSecret = %q, want the opened value", got.ClientSecret)
	}
	if !got.Enabled || got.Issuer != "https://idp" || got.ClientID != "cid" || got.UpdatedBy != "admin" {
		t.Errorf("decoded settings wrong: %+v", got)
	}
	if len(got.Scopes) != 3 || got.Scopes[0] != "openid" {
		t.Errorf("Scopes = %v, want the three split words", got.Scopes)
	}

	// NULL secret (a row saved before one was ever set) opens as "", not an error.
	f.mu.Lock()
	f.rows = [][]driver.Value{{false, "https://idp", "cid", nil, "", "", time.Time{}, ""}}
	f.mu.Unlock()
	got, found, err = st.Load(context.Background())
	if err != nil || !found || got.ClientSecret != "" {
		t.Errorf("NULL secret: %+v %v %v", got, found, err)
	}

	// SQLite hands back unix seconds in an INTEGER; same Load must decode it.
	lite := New(db, sqlstore.SQLite, "sso_settings", sealer) // same fake: only decoding differs
	f.mu.Lock()
	f.rows = [][]driver.Value{{true, "https://idp", "cid", sealed, "", "openid", now.Unix(), "admin"}}
	f.mu.Unlock()
	if got, found, err := lite.Load(context.Background()); err != nil || !found || !got.UpdatedAt.Equal(now) {
		t.Errorf("sqlite-style row: %+v %v %v, want updated_at %v", got, found, err, now)
	}

	// An unreadable seal must surface as ErrSealed for the app to report.
	f.mu.Lock()
	f.rows = [][]driver.Value{{true, "https://idp", "cid", "v1:notourframe", "", "", time.Time{}, ""}}
	f.mu.Unlock()
	if _, _, err := st.Load(context.Background()); !errors.Is(err, ssoconfig.ErrSealed) {
		t.Errorf("Load over foreign sealed value = %v, want ErrSealed", err)
	}

	// No row: never saved, not an error.
	f.mu.Lock()
	f.rows = nil
	f.mu.Unlock()
	if _, found, err := st.Load(context.Background()); err != nil || found {
		t.Errorf("empty table Load = %v, %v; want false, nil", found, err)
	}

	// Save failures propagate for Update to report.
	f.mu.Lock()
	f.execErr = errors.New("disk on fire")
	f.mu.Unlock()
	if err := st.Save(context.Background(), ssoconfig.Settings{}); err == nil {
		t.Error("Save must propagate driver failures")
	}
}

func TestTableGuardRejectsInjection(t *testing.T) {
	db, _ := newFakeDB(t, "-guard")
	sealer := testSealer(t)

	defer func() {
		if recover() == nil {
			t.Error(`New with "settings; DROP TABLE" must panic`)
		}
	}()
	New(db, sqlstore.Postgres, "settings; DROP TABLE", sealer)
}
