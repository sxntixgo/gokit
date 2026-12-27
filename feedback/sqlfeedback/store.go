// Package sqlfeedback stores feedback.Settings in one row of a SQL database, with the same Dialect
// switch as session/sqlstore: Postgres gets $n placeholders and timestamptz, SQLite gets ? and
// unix-second INTEGERs. The API key is sealed with an ssoconfig.Sealer (the app's own secret), so a
// database dump holds no usable key:
//
//	db.ExecContext(ctx, sqlfeedback.Schema(sqlstore.Postgres, "feedback_settings")) // in a migration
//
// A table made before the list column (gokit a5543a2) needs AddList's statement in a migration.
//
//	store := sqlfeedback.New(db, sqlstore.Postgres, "feedback_settings", sealer)
//	mgr, err := feedback.NewManager(ctx, feedback.ManagerConfig{Store: store, Env: env})
package sqlfeedback

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sxntixgo/gokit/feedback"
	"github.com/sxntixgo/gokit/session/sqlstore"
	"github.com/sxntixgo/gokit/ssoconfig"
)

const columns = "enabled, url, key_sealed, list, updated_at, updated_by"

// The CHECK keeps it one row: these are settings, not records.
const schema = `CREATE TABLE IF NOT EXISTS %s (
	id integer PRIMARY KEY CHECK (id = 1),
	enabled boolean NOT NULL DEFAULT false,
	url text NOT NULL DEFAULT '',
	key_sealed text,
	list text NOT NULL DEFAULT '',
	updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_by text NOT NULL DEFAULT ''
);`

// checkTable is the one guard on the only name that reaches SQL: lowercase letters, digits after
// the first character, and underscores. A wrong name is a coding mistake, so it panics.
func checkTable(name string) {
	ok := name != "" && len(name) <= 63
	for i := 0; ok && i < len(name); i++ {
		c := name[i]
		ok = c >= 'a' && c <= 'z' || c == '_' || (i > 0 && c >= '0' && c <= '9')
	}
	if !ok {
		panic(fmt.Sprintf("sqlfeedback: unsafe table name %q", name))
	}
}

// Schema returns the CREATE TABLE statement for table, for the app's migration.
func Schema(d sqlstore.Dialect, table string) string {
	checkTable(table)
	ts := "timestamptz"
	if d == sqlstore.SQLite {
		ts = "INTEGER"
	}
	return fmt.Sprintf(schema, table, ts)
}

// AddList returns the statement that adds the list column to a table Schema made before it had
// one, for the app's next migration. It is the same for Postgres and SQLite.
func AddList(table string) string {
	checkTable(table)
	return fmt.Sprintf("ALTER TABLE %s ADD COLUMN list text NOT NULL DEFAULT '';", table)
}

// Store is a feedback.Store over a SQL table; safe for concurrent use.
type Store struct {
	db         *sql.DB
	d          sqlstore.Dialect
	sealer     *ssoconfig.Sealer
	load, save string
}

var _ feedback.Store = (*Store)(nil)

// New returns a Store for table (created with Schema first). sealer is required: the key is never
// stored in plaintext.
func New(db *sql.DB, d sqlstore.Dialect, table string, sealer *ssoconfig.Sealer) *Store {
	checkTable(table)
	if sealer == nil {
		panic("sqlfeedback: New requires a Sealer")
	}
	ph := func(i int) string {
		if d == sqlstore.SQLite {
			return "?"
		}
		return fmt.Sprintf("$%d", i)
	}
	return &Store{
		db: db, d: d, sealer: sealer,
		load: fmt.Sprintf("SELECT %s FROM %s WHERE id = 1", columns, table),
		save: fmt.Sprintf("INSERT INTO %s (%s, id) VALUES (%s, %s, %s, %s, %s, %s, 1) ON CONFLICT(id) DO UPDATE SET "+
			"enabled = EXCLUDED.enabled, url = EXCLUDED.url, key_sealed = EXCLUDED.key_sealed, list = EXCLUDED.list, "+
			"updated_at = EXCLUDED.updated_at, updated_by = EXCLUDED.updated_by",
			table, columns, ph(1), ph(2), ph(3), ph(4), ph(5), ph(6)),
	}
}

// Load returns the stored settings; found=false while nothing was saved. A key this Sealer can't
// open comes back as an error wrapping feedback.ErrKeyUnreadable, with the other fields.
func (s *Store) Load(ctx context.Context) (feedback.Settings, bool, error) {
	var (
		st     feedback.Settings
		sealed sql.NullString
		at     any
	)
	err := s.db.QueryRowContext(ctx, s.load).Scan(&st.Enabled, &st.URL, &sealed, &st.List, &at, &st.UpdatedBy)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return feedback.Settings{}, false, nil
	case err != nil:
		return feedback.Settings{}, false, fmt.Errorf("sqlfeedback: loading: %w", err)
	}
	if st.UpdatedAt, err = toTime(at); err != nil {
		return feedback.Settings{}, false, err
	}
	if sealed.Valid && sealed.String != "" {
		key, err := s.sealer.Open(sealed.String)
		if err != nil {
			return st, true, fmt.Errorf("sqlfeedback: %w (%v)", feedback.ErrKeyUnreadable, err)
		}
		st.Key = key
	}
	return st, true, nil
}

// Save writes the one row, sealing the key; no key is stored as NULL.
func (s *Store) Save(ctx context.Context, st feedback.Settings) error {
	sealed := any(nil)
	if st.Key != "" {
		v, err := s.sealer.Seal(st.Key)
		if err != nil {
			return fmt.Errorf("sqlfeedback: sealing the key: %w", err)
		}
		sealed = v
	}
	var at any = st.UpdatedAt.UTC()
	if s.d == sqlstore.SQLite {
		at = st.UpdatedAt.Unix()
	}
	if _, err := s.db.ExecContext(ctx, s.save, st.Enabled, st.URL, sealed, st.List, at, st.UpdatedBy); err != nil {
		return fmt.Errorf("sqlfeedback: saving: %w", err)
	}
	return nil
}

func toTime(v any) (time.Time, error) {
	switch t := v.(type) {
	case time.Time:
		return t.UTC(), nil
	case int64:
		return time.Unix(t, 0).UTC(), nil
	default:
		return time.Time{}, fmt.Errorf("sqlfeedback: cannot read %T as a time", v)
	}
}
