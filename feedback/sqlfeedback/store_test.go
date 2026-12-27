package sqlfeedback

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sxntixgo/gokit/feedback"
	"github.com/sxntixgo/gokit/session/sqlstore"
	"github.com/sxntixgo/gokit/ssoconfig"
)

// A one-row table in memory behind database/sql: Exec of the upsert replaces the row, the SELECT
// returns it. Enough to check the SQL contract and the sealing without a database in this module.
type table struct {
	mu       sync.Mutex
	row      []driver.Value
	queries  []string
	execErr  error
	queryErr error
}

var (
	tablesMu sync.Mutex
	tables   = map[string]*table{}
)

type drv struct{}

func (drv) Open(name string) (driver.Conn, error) { return conn{name}, nil }

type conn struct{ name string }

func (c conn) Prepare(q string) (driver.Stmt, error) { return stmt{c.name, q}, nil }
func (conn) Close() error                            { return nil }
func (conn) Begin() (driver.Tx, error)               { return nil, errors.New("no transactions") }

type stmt struct{ name, q string }

func (stmt) Close() error  { return nil }
func (stmt) NumInput() int { return -1 }

func get(name string) *table {
	tablesMu.Lock()
	defer tablesMu.Unlock()
	return tables[name]
}

func (s stmt) Exec(args []driver.Value) (driver.Result, error) {
	t := get(s.name)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.execErr != nil {
		return nil, t.execErr
	}
	t.queries = append(t.queries, s.q)
	t.row = append([]driver.Value(nil), args...)
	return driver.RowsAffected(1), nil
}

func (s stmt) Query([]driver.Value) (driver.Rows, error) {
	t := get(s.name)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.queryErr != nil {
		return nil, t.queryErr
	}
	t.queries = append(t.queries, s.q)
	return &rows{row: t.row}, nil
}

type rows struct {
	row  []driver.Value
	done bool
}

func (*rows) Columns() []string { return strings.Split(columns, ", ") }
func (*rows) Close() error      { return nil }
func (r *rows) Next(dest []driver.Value) error {
	if r.done || r.row == nil {
		return io.EOF
	}
	copy(dest, r.row)
	r.done = true
	return nil
}

func init() { sql.Register("sqlfeedback-fake", drv{}) }

func open(t *testing.T) (*sql.DB, *table) {
	t.Helper()
	tb := &table{}
	tablesMu.Lock()
	tables[t.Name()] = tb
	tablesMu.Unlock()
	db, err := sql.Open("sqlfeedback-fake", t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, tb
}

func sealer(t *testing.T, secret string) *ssoconfig.Sealer {
	t.Helper()
	s, err := ssoconfig.NewSealer([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

const secret = "0123456789abcdef0123456789abcdef" // sensitive-ok: test-only app secret

func TestSchema(t *testing.T) {
	pg, lite := Schema(sqlstore.Postgres, "feedback_settings"), Schema(sqlstore.SQLite, "feedback_settings2")
	if !strings.Contains(pg, "CREATE TABLE IF NOT EXISTS feedback_settings (") || !strings.Contains(pg, "timestamptz") {
		t.Fatal(pg)
	}
	if !strings.Contains(lite, "feedback_settings2") || !strings.Contains(lite, "updated_at INTEGER") {
		t.Fatal(lite)
	}
}

func TestAddList(t *testing.T) {
	if got := AddList("feedback_settings"); got != "ALTER TABLE feedback_settings ADD COLUMN list text NOT NULL DEFAULT '';" {
		t.Fatal(got)
	}
	if !strings.Contains(Schema(sqlstore.SQLite, "fs"), "list text NOT NULL DEFAULT ''") {
		t.Fatal("Schema has no list column")
	}
}

func TestUnsafeNamesAndMissingSealerPanic(t *testing.T) {
	for _, name := range []string{"", "Feedback", "1st", "a;drop", strings.Repeat("a", 64)} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%q was accepted", name)
				}
			}()
			Schema(sqlstore.Postgres, name)
		}()
	}
	defer func() {
		if recover() == nil {
			t.Error("New without a Sealer")
		}
	}()
	New(nil, sqlstore.Postgres, "feedback_settings", nil)
}

func TestSaveSealsAndLoadOpens(t *testing.T) {
	for _, d := range []sqlstore.Dialect{sqlstore.Postgres, sqlstore.SQLite} {
		db, tb := open(t)
		s := New(db, d, "feedback_settings", sealer(t, secret))
		ctx := context.Background()

		if _, found, err := s.Load(ctx); found || err != nil {
			t.Fatalf("empty table: %v %v", found, err)
		}
		at := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
		in := feedback.Settings{Enabled: true, URL: "https://todo.example/api/v1/feedback", Key: "todo_pat_secret", List: "Ideas", UpdatedAt: at, UpdatedBy: "u1"}
		if err := s.Save(ctx, in); err != nil {
			t.Fatal(err)
		}
		if sealed, _ := tb.row[2].(string); sealed == "" || strings.Contains(sealed, "todo_pat_secret") {
			t.Fatalf("the key is stored as %v", tb.row[2])
		}
		if d == sqlstore.SQLite {
			if tb.row[4] != at.Unix() || !strings.Contains(tb.queries[len(tb.queries)-1], "VALUES (?, ?, ?, ?, ?, ?, 1)") {
				t.Fatalf("SQLite: %v %q", tb.row[4], tb.queries)
			}
		} else if !strings.Contains(tb.queries[len(tb.queries)-1], "VALUES ($1, $2, $3, $4, $5, $6, 1) ON CONFLICT(id)") {
			t.Fatalf("Postgres: %q", tb.queries)
		}
		out, found, err := s.Load(ctx)
		if err != nil || !found || out != in {
			t.Fatalf("%v: %+v %v %v", d, out, found, err)
		}

		// No key: NULL, and it loads as none.
		if err := s.Save(ctx, feedback.Settings{URL: "https://todo.example/x", UpdatedAt: at}); err != nil || tb.row[2] != nil {
			t.Fatalf("no key: %v %v", err, tb.row[2])
		}
		if out, _, _ := s.Load(ctx); out.Key != "" {
			t.Fatal(out.Key)
		}
	}
}

func TestAnotherSecretCantReadTheKey(t *testing.T) {
	db, _ := open(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	if err := New(db, sqlstore.Postgres, "fs", sealer(t, secret)).Save(ctx, feedback.Settings{Enabled: true, URL: "https://t.example/x", Key: "k", UpdatedAt: at}); err != nil {
		t.Fatal(err)
	}
	out, found, err := New(db, sqlstore.Postgres, "fs", sealer(t, strings.Repeat("z", 32))).Load(ctx)
	if !errors.Is(err, feedback.ErrKeyUnreadable) || !found || out.URL != "https://t.example/x" || out.Key != "" {
		t.Fatalf("%+v %v %v", out, found, err)
	}
}

func TestFailures(t *testing.T) {
	db, tb := open(t)
	s := New(db, sqlstore.Postgres, "fs", sealer(t, secret))
	ctx := context.Background()
	tb.queryErr = errors.New("down")
	if _, _, err := s.Load(ctx); err == nil || !strings.Contains(err.Error(), "down") {
		t.Fatal(err)
	}
	tb.queryErr, tb.execErr = nil, errors.New("read-only")
	if err := s.Save(ctx, feedback.Settings{}); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatal(err)
	}
	tb.execErr = nil
	tb.row = []driver.Value{true, "u", nil, "", "yesterday", ""}
	if _, _, err := s.Load(ctx); err == nil || !strings.Contains(err.Error(), "as a time") {
		t.Fatal(err)
	}
}

func TestWorksWithTheManager(t *testing.T) {
	db, _ := open(t)
	ctx := context.Background()
	store := New(db, sqlstore.SQLite, "fs", sealer(t, secret))
	m, err := feedback.NewManager(ctx, feedback.ManagerConfig{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	on, url, key := true, "https://todo.example/api/v1/feedback", "todo_pat_x"
	if _, err := m.Update(ctx, "a1", feedback.Patch{Enabled: &on, URL: &url, Key: &key}); err != nil {
		t.Fatal(err)
	}
	again, err := feedback.NewManager(ctx, feedback.ManagerConfig{Store: store})
	if err != nil || again.Current().Key != key || !again.View().Enabled {
		t.Fatalf("%+v %v", again.View(), err)
	}
}
