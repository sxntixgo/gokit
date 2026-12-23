package sqlstore_test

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

	"github.com/sxntixgo/gokit/session"
	"github.com/sxntixgo/gokit/session/sqlstore"
)

// -- a recording database/sql driver ---------------------------------------
//
// Enough of the driver protocol to capture the SQL text and arguments each
// Store method sends, and to hand back canned rows or affected counts. It is
// not a SQL engine, so the full sessiontest.Conformance suite cannot run on
// it; these tests instead pin exactly what sqlstore promises: statements per
// dialect, NULL/time mappings and ErrNotFound translation.

type call struct {
	query string
	args  []driver.Value
}

type fake struct {
	mu       sync.Mutex
	calls    []call
	rows     *fakeRows // handed to the next Query (consumed once)
	affected int64     // RowsAffected for every Exec
	execErr  error
}

func (f *fake) record(q string, args []driver.Value) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call{q, args})
}

// lastCall returns and forgets the most recent recorded statement.
func (f *fake) lastCall(t *testing.T) call {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("no SQL was executed")
	}
	c := f.calls[len(f.calls)-1]
	f.calls = f.calls[:len(f.calls)-1]
	return c
}

func (f *fake) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.rows, f.affected, f.execErr = nil, nil, 0, nil
}

type fakeRows struct {
	cols []string
	vals [][]driver.Value
	i    int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dest, r.vals[r.i])
	r.i++
	return nil
}

type fakeStmt struct {
	f *fake
	q string
}

func (s *fakeStmt) Close() error  { return nil }
func (s *fakeStmt) NumInput() int { return -1 }

func (s *fakeStmt) Exec(args []driver.Value) (driver.Result, error) {
	s.f.record(s.q, args)
	if s.f.execErr != nil {
		return nil, s.f.execErr
	}
	return driver.RowsAffected(s.f.affected), nil
}

func (s *fakeStmt) Query(args []driver.Value) (driver.Rows, error) {
	s.f.record(s.q, args)
	if s.f.execErr != nil {
		return nil, s.f.execErr
	}
	r := s.f.rows
	if r == nil {
		r = &fakeRows{cols: cols}
	}
	return r, nil
}

type fakeConn struct{ f *fake }

func (c fakeConn) Prepare(q string) (driver.Stmt, error) { return &fakeStmt{c.f, q}, nil }
func (c fakeConn) Close() error                          { return nil }
func (c fakeConn) Begin() (driver.Tx, error) {
	return nil, errors.New("sqlstore_test: no transactions")
}

type fakeDriver struct{}

func (fakeDriver) Open(dsn string) (driver.Conn, error) {
	fakesMu.Lock()
	defer fakesMu.Unlock()
	if f := fakes[dsn]; f != nil {
		return fakeConn{f}, nil
	}
	return nil, fmt.Errorf("sqlstore_test: unknown dsn %q", dsn)
}

var (
	fakes   = map[string]*fake{}
	fakesMu sync.Mutex
	nextDSN int
)

// cols are the columns Store methods select; sqlstore must scan exactly this
// order. Get selects six (the id is already known), ListUser seven.
var cols = []string{"user_id", "device", "data", "created_at", "last_seen", "expires_at"}

func init() { sql.Register("sqlstorefake", fakeDriver{}) }

func newDB(t *testing.T) (*sql.DB, *fake) {
	t.Helper()
	fakesMu.Lock()
	nextDSN++
	dsn := fmt.Sprintf("fake-%d", nextDSN)
	f := &fake{}
	fakes[dsn] = f
	fakesMu.Unlock()
	db, err := sql.Open("sqlstorefake", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, f
}

// row builds one stored session: user u on device d with unix-second times
// (the SQLite encoding).
func row(u, d string, seen, exp int64) []driver.Value {
	return []driver.Value{u, d, []byte("blob"), int64(1_000), int64(seen), int64(exp)}
}

var when = time.Unix(1_000, 0).UTC()

// -- tests ------------------------------------------------------------------

func TestSchemaPostgres(t *testing.T) {
	got := sqlstore.Schema(sqlstore.Postgres, "app_sessions")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS app_sessions",
		"id text PRIMARY KEY",
		"data bytea",
		"created_at timestamptz NOT NULL",
		"expires_at timestamptz NOT NULL",
		"CREATE INDEX IF NOT EXISTS app_sessions_user_id_idx ON app_sessions (user_id)",
		"CREATE INDEX IF NOT EXISTS app_sessions_expires_at_idx ON app_sessions (expires_at)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Postgres schema lacks %q:\n%s", want, got)
		}
	}
}

func TestSchemaSQLite(t *testing.T) {
	got := sqlstore.Schema(sqlstore.SQLite, "sessions")
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS sessions",
		"id text PRIMARY KEY",
		"data blob",
		"created_at INTEGER NOT NULL",
		"expires_at INTEGER NOT NULL",
		"CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions (user_id)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("SQLite schema lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "timestamptz") || strings.Contains(got, "bytea") {
		t.Errorf("SQLite schema carries Postgres types:\n%s", got)
	}
}

func TestRejectsUnsafeTableNames(t *testing.T) {
	bad := []string{"", "1sessions", "Sessions", "ses-sions", `ses"; DROP TABLE users; --`, "ses sions"}
	for _, name := range bad {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("New accepted table name %q; it must panic (it would be interpolated into SQL)", name)
				}
			}()
			sqlstore.New(nil, sqlstore.Postgres, name)
		}()
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Schema accepted table name %q", name)
				}
			}()
			sqlstore.Schema(sqlstore.SQLite, name)
		}()
	}
	for _, good := range []string{"sessions", "_oauth_sessions", "app2_sessions"} {
		if sqlstore.Schema(sqlstore.Postgres, good) == "" {
			t.Errorf("Schema rejected valid table name %q", good)
		}
	}
}

func TestCreateSendsFullRow(t *testing.T) {
	db, f := newDB(t)
	st := sqlstore.New(db, sqlstore.SQLite, "sessions")
	ctx := context.Background()
	s := session.Session{ID: "hash", UserID: "u1", Device: "phone", Data: []byte("x"),
		CreatedAt: when, LastSeen: when, ExpiresAt: when.Add(time.Hour)}
	if err := st.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	c := f.lastCall(t)
	if !strings.HasPrefix(c.query, "INSERT INTO sessions") || strings.Contains(c.query, "$1") {
		t.Errorf("SQLite INSERT wrong: %q", c.query)
	}
	wantArgs := []driver.Value{"hash", "u1", "phone", []byte("x"), s.CreatedAt.Unix(), s.LastSeen.Unix(), s.ExpiresAt.Unix()}
	if len(c.args) != 7 || fmt.Sprint(c.args) != fmt.Sprint(wantArgs) {
		t.Errorf("args: got %v, want %v (SQLite stores unix seconds)", c.args, wantArgs)
	}

	// Postgres passes time.Time and $n placeholders.
	db2, f2 := newDB(t)
	pg := sqlstore.New(db2, sqlstore.Postgres, "sessions")
	if err := pg.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	c = f2.lastCall(t)
	if !strings.Contains(c.query, "$7") || fmt.Sprint(c.args[4]) != fmt.Sprint(when) {
		t.Errorf("Postgres INSERT wrong: %q args=%v", c.query, c.args)
	}

	// Limits are enforced before touching the database.
	f.reset()
	if err := st.Create(ctx, session.Session{ID: "h", UserID: "u", Device: strings.Repeat("d", 129), CreatedAt: when}); err == nil {
		t.Error("Create with an over-long device must fail")
	}
	if err := st.Create(ctx, session.Session{ID: "h2", UserID: "u", Data: make([]byte, session.MaxDataLen+1), CreatedAt: when}); err == nil {
		t.Error("Create with oversized data must fail")
	}
	f.mu.Lock()
	n := len(f.calls)
	f.mu.Unlock()
	if n != 0 {
		t.Errorf("rejected rows still reached the database (%d statements)", n)
	}
}

func TestGetMapsRowsAndMissing(t *testing.T) {
	db, f := newDB(t)
	st := sqlstore.New(db, sqlstore.SQLite, "sessions")
	ctx := context.Background()

	f.rows = &fakeRows{cols: cols, vals: [][]driver.Value{row("u1", "laptop", 2_000, 9_000)}}
	got, err := st.Get(ctx, "deadbeef")
	if err != nil {
		t.Fatal(err)
	}
	c := f.lastCall(t)
	if !strings.Contains(c.query, "FROM sessions") || !strings.Contains(c.query, "id = ?") || fmt.Sprint(c.args) != "[deadbeef]" {
		t.Errorf("SQLite SELECT wrong: %q %v", c.query, c.args)
	}
	if got.ID != "deadbeef" || got.UserID != "u1" || got.Device != "laptop" || string(got.Data) != "blob" ||
		!got.CreatedAt.Equal(when) || !got.LastSeen.Equal(time.Unix(2_000, 0).UTC()) || !got.ExpiresAt.Equal(time.Unix(9_000, 0).UTC()) {
		t.Errorf("Get mapped %+v, want the stored session (unix seconds decoded)", got)
	}

	f.rows = &fakeRows{cols: cols} // no rows at all
	if _, err := st.Get(ctx, "ghost"); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("unknown id: got %v, want ErrNotFound", err)
	}

	// Postgres scans time.Time straight through.
	db2, f2 := newDB(t)
	pg := sqlstore.New(db2, sqlstore.Postgres, "sessions")
	f2.rows = &fakeRows{cols: cols, vals: [][]driver.Value{{"u1", "", nil, when, when, when}}}
	got, err = pg.Get(ctx, "id1")
	if err != nil {
		t.Fatal(err)
	}
	if !got.CreatedAt.Equal(when) || len(got.Data) != 0 || got.Device != "" {
		t.Errorf("Postgres Get: %+v", got)
	}
	c = f2.lastCall(t)
	if !strings.Contains(c.query, "id = $1") {
		t.Errorf("Postgres SELECT wrong: %q", c.query)
	}
}

func TestTouchAndSetData(t *testing.T) {
	db, f := newDB(t)
	st := sqlstore.New(db, sqlstore.SQLite, "sessions")
	ctx := context.Background()
	a, b := when.Add(time.Hour), when.Add(2*time.Hour)

	if err := st.Touch(ctx, "abc", a, b); !errors.Is(err, session.ErrNotFound) { // affected defaults to 0 → gone
		t.Errorf("Touch of a missing row: got %v, want ErrNotFound", err)
	}
	c := f.lastCall(t)
	if !strings.HasPrefix(c.query, "UPDATE sessions SET") || !strings.Contains(c.query, "WHERE id = ?") {
		t.Errorf("Touch SQL wrong: %q", c.query)
	}
	if fmt.Sprint(c.args) != fmt.Sprint([]driver.Value{a.Unix(), b.Unix(), "abc"}) {
		t.Errorf("Touch args: %v", c.args)
	}

	f.affected = 1
	if err := st.Touch(ctx, "abc", a, b); err != nil {
		t.Errorf("Touch of a live row: %v", err)
	}
	f.reset()

	if err := st.SetData(ctx, "abc", []byte("flow")); err == nil || !errors.Is(err, session.ErrNotFound) {
		t.Errorf("SetData on a missing row: got %v, want ErrNotFound (affected=0)", err)
	}
	c = f.lastCall(t)
	if !strings.Contains(c.query, "SET data = ?") || !strings.Contains(c.query, "WHERE id = ?") {
		t.Errorf("SetData SQL wrong: %q", c.query)
	}
	blob, _ := c.args[0].([]byte)
	if len(c.args) != 2 || string(blob) != "flow" || c.args[1] != "abc" {
		t.Errorf("SetData args wrong: %#v", c.args)
	}

	f.affected = 1
	if err := st.SetData(ctx, "abc", nil); err != nil { // clearing data is a plain UPDATE to NULL
		t.Errorf("clearing data: %v", err)
	}
	c = f.lastCall(t)
	if c.args[0] != nil {
		t.Errorf("cleared data should be stored as NULL, sent %v", c.args[0])
	}

	f.reset() // oversized data never leaves the process
	if err := st.SetData(ctx, "abc", make([]byte, session.MaxDataLen+1)); err == nil {
		t.Error("oversized SetData must fail")
	}
	f.mu.Lock()
	n := len(f.calls)
	f.mu.Unlock()
	if n != 0 {
		t.Errorf("rejected data still reached the database (%d statements)", n)
	}
}

func TestDeleteIsForgiving(t *testing.T) {
	db, f := newDB(t)
	st := sqlstore.New(db, sqlstore.SQLite, "sessions")
	if err := st.Delete(context.Background(), "abc"); err != nil { // affected=0: already gone
		t.Errorf("Delete of a missing row must be quiet, got %v", err)
	}
	c := f.lastCall(t)
	if !strings.HasPrefix(c.query, "DELETE FROM sessions WHERE id = ?") || fmt.Sprint(c.args) != "[abc]" {
		t.Errorf("Delete SQL wrong: %q %v", c.query, c.args)
	}
}

func TestBulkDeletes(t *testing.T) {
	db, f := newDB(t)
	st := sqlstore.New(db, sqlstore.Postgres, "sessions")
	ctx := context.Background()

	f.affected = 3
	if n, err := st.DeleteUser(ctx, "u1"); err != nil || n != 3 {
		t.Errorf("DeleteUser = %d, %v; want 3", n, err)
	}
	c := f.lastCall(t)
	if !strings.Contains(c.query, "WHERE user_id = $1") || fmt.Sprint(c.args) != "[u1]" {
		t.Errorf("DeleteUser SQL wrong: %q %v", c.query, c.args)
	}

	f.affected = 2
	if n, err := st.DeleteUserExcept(ctx, "u1", "keep"); err != nil || n != 2 {
		t.Errorf("DeleteUserExcept = %d, %v; want 2", n, err)
	}
	c = f.lastCall(t)
	if !strings.Contains(c.query, "user_id = $1") || !strings.Contains(c.query, "id <> $2") || fmt.Sprint(c.args) != "[u1 keep]" {
		t.Errorf("DeleteUserExcept SQL wrong: %q %v", c.query, c.args)
	}

	f.affected = 5
	if n, err := st.DeleteExpired(ctx, when); err != nil || n != 5 {
		t.Errorf("DeleteExpired = %d, %v; want 5", n, err)
	}
	c = f.lastCall(t)
	if !strings.Contains(c.query, "expires_at <= $1") { // <= : a row due exactly now is dead
		t.Errorf("DeleteExpired SQL wrong: %q", c.query)
	}

	f.affected = 0
	if n, err := st.DeleteUser(ctx, "nobody"); err != nil || n != 0 {
		t.Errorf("zero-row sweeps must not error: %d, %v", n, err)
	}
}

func TestListUser(t *testing.T) {
	db, f := newDB(t)
	st := sqlstore.New(db, sqlstore.SQLite, "sessions")
	ctx := context.Background()

	f.rows = &fakeRows{cols: append([]string{"id"}, cols...), vals: [][]driver.Value{
		append([]driver.Value{"s1"}, row("u1", "phone", 2_000, 9_000)...),
		append([]driver.Value{"s2"}, row("u1", "watch", 3_000, 8_000)...),
	}}
	got, err := st.ListUser(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	c := f.lastCall(t)
	if !strings.Contains(c.query, "WHERE user_id = ?") || fmt.Sprint(c.args) != "[u1]" {
		t.Errorf("ListUser SQL wrong: %q %v", c.query, c.args)
	}
	if len(got) != 2 || got[0].ID != "s1" || got[1].ID != "s2" || got[1].Device != "watch" {
		t.Errorf("ListUser mapped %+v", got)
	}

	f.rows = &fakeRows{cols: append([]string{"id"}, cols...)}
	if got, err := st.ListUser(ctx, "nobody"); err != nil || len(got) != 0 {
		t.Errorf("empty ListUser = %+v, %v; want none", got, err)
	}
}
