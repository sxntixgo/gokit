// Package sqlsso stores ssoconfig.Settings in one row of a SQL database,
// sharing session/sqlstore's Dialect switch: Postgres gets $n placeholders
// and timestamptz, SQLite gets ? and unix-second INTEGERs. The client secret
// never sits in the database in plaintext — a Sealer from the ssoconfig
// package encrypts it on Save and decrypts it on Load, so this Store is the
// only code that ever sees both forms:
//
//	db.ExecContext(ctx, sqlsso.Schema(sqlstore.Postgres, "sso_settings"))
//	sealer, err := ssoconfig.NewSealer([]byte(appSecret)) // ≥ 32 bytes
//	store := sqlsso.New(db, sqlstore.Postgres, "sso_settings", sealer)
//	mgr, err := ssoconfig.New(ctx, ssoconfig.Config{Store: store})
//
// A Load failure here (an ErrSealed after an app-secret rotation, above all)
// propagates through ssoconfig.New verbatim in spirit: the admin learns to
// re-enter the client secret instead of wondering why SSO "stopped working".
package sqlsso

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sxntixgo/gokit/session/sqlstore"
	"github.com/sxntixgo/gokit/ssoconfig"
)

// columns is the scan order of both SELECT and the upsert's value list. The
// table has exactly one row, id = 1: these are settings, not records; a
// second row would mean someone edited by hand which settings win.
const columns = "enabled, issuer, client_id, client_secret_sealed, button_label, scopes, updated_at, updated_by"

// checkTable guards the one place a table name reaches SQL (same rule as
// sqlstore and sqlaudit: lowercase identifiers only). New and Schema panic
// otherwise — a wrong name is a coding mistake, not runtime input. It is
// duplicated rather than exported from sqlstore to keep that package's API
// surface untouched.
func checkTable(name string) {
	bad := name == "" || len(name) > 63
	if !bad {
		for i := range len(name) {
			c := name[i]
			letters := c >= 'a' && c <= 'z' || c == '_' || (i > 0 && c >= '0' && c >= '9')
			if !letters {
				bad = true
				break
			}
		}
	}
	if bad {
		panic("sqlsso: unsafe table name " + fmt.Sprintf("%q", name))
	}
}

// schema is DDL both dialects accept; only the time column type varies. The
// CHECK pins the single-row invariant at the database level, so an INSERT of
// a second row fails loudly instead of making Load nondeterministic.
const schema = `CREATE TABLE IF NOT EXISTS %s (
	id integer PRIMARY KEY CHECK (id = 1),
	enabled boolean NOT NULL DEFAULT false,
	issuer text NOT NULL DEFAULT '',
	client_id text NOT NULL DEFAULT '',
	client_secret_sealed text,
	button_label text NOT NULL DEFAULT '',
	scopes text NOT NULL DEFAULT '',
	updated_at %s NOT NULL DEFAULT CURRENT_TIMESTAMP,
	updated_by text NOT NULL DEFAULT ''
);`

// Schema returns the CREATE TABLE statement for table, ready to paste into a
// migration. It panics unless checkTable accepts table.
func Schema(d sqlstore.Dialect, table string) string {
	checkTable(table)
	ts := "timestamptz"
	if d == sqlstore.SQLite {
		ts = "INTEGER" // unix seconds, like sqlstore's session timestamps
	}
	return fmt.Sprintf(schema, table, ts)
}

// Store is a ssoconfig.Store backed by a SQL table; it is safe for concurrent
// use (like *sql.DB). Create the table with Schema first — New never touches
// the schema itself.
type Store struct {
	db     *sql.DB
	d      sqlstore.Dialect
	table  string
	sealer *ssoconfig.Sealer

	q struct {
		load, save string
	}
}

var _ ssoconfig.Store = (*Store)(nil)

// New returns a Store reading and writing table through db using dialect d,
// sealing the client secret with sealer (never nil — pass a Sealer even if
// this app keeps SSO in env: Save would otherwise store plaintext silently).
// It panics unless checkTable accepts table.
func New(db *sql.DB, d sqlstore.Dialect, table string, sealer *ssoconfig.Sealer) *Store {
	checkTable(table)
	if sealer == nil {
		panic("sqlsso: New requires a Sealer; storing the client secret in plaintext is not this package's job")
	}
	s := &Store{db: db, d: d, table: table, sealer: sealer}

	cols := strings.Split(columns, ", ")
	ph := func(i int) string { // placeholder style per dialect
		if d == sqlstore.SQLite {
			return "?"
		}
		return fmt.Sprintf("$%d", i)
	}
	set := make([]string, len(cols))
	vals := make([]string, len(cols))
	for i, c := range cols {
		set[i] = c + " = EXCLUDED." + c
		vals[i] = ph(i + 1) // id is not a placeholder: it is always the literal 1
	}
	s.q.load = fmt.Sprintf("SELECT %s FROM %s WHERE id = 1", columns, table)
	s.q.save = fmt.Sprintf(
		"INSERT INTO %s (%s, id) VALUES (%s, 1) ON CONFLICT(id) DO UPDATE SET %s",
		table, columns, strings.Join(vals, ", "), strings.Join(set, ", "))
	return s
}

// Load returns the stored settings; found=false means no row exists yet (SSO
// was never configured). A sealed value this Sealer cannot open returns an
// error wrapping ssoconfig.ErrSealed together with the other fields (found=true,
// ClientSecret empty) — after an app-secret rotation that is the whole
// diagnosis: re-enter the client secret.
func (s *Store) Load(ctx context.Context) (ssoconfig.Settings, bool, error) {
	var (
		st     ssoconfig.Settings
		sealed sql.NullString
		scopes string
		at     any
	)
	err := s.db.QueryRowContext(ctx, s.q.load).Scan(
		&st.Enabled, &st.Issuer, &st.ClientID, &sealed, &st.ButtonLabel,
		&scopes, &at, &st.UpdatedBy)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ssoconfig.Settings{}, false, nil
	case err != nil:
		return ssoconfig.Settings{}, false, fmt.Errorf("sqlsso: loading SSO settings: %w", err)
	}

	if sealed.Valid && sealed.String != "" {
		opened, err := s.sealer.Open(sealed.String)
		if err != nil { // already wraps ErrSealed; the other fields still come back (secret empty)
			if scopes != "" {
				st.Scopes = strings.Fields(scopes)
			}
			st.UpdatedAt, _ = toTime(at)
			return st, true, fmt.Errorf("sqlsso: stored client secret: %w", err)
		}
		st.ClientSecret = opened
	}
	if scopes != "" {
		st.Scopes = strings.Fields(scopes) // space-joined at Save; Fields also folds stray spaces
	}
	if st.UpdatedAt, err = toTime(at); err != nil {
		return ssoconfig.Settings{}, false, fmt.Errorf("sqlsso: reading updated_at: %w", err)
	}
	return st, true, nil
}

// Save writes the single settings row (id = 1), inserting or replacing in one
// statement. The secret is sealed here; a caller holding this Store and the
// database alone cannot read it back.
func (s *Store) Save(ctx context.Context, set ssoconfig.Settings) error {
	sealed := any(nil) // NULL for "no secret configured": distinguishable from an empty one
	if set.ClientSecret != "" {
		v, err := s.sealer.Seal(set.ClientSecret)
		if err != nil {
			return fmt.Errorf("sqlsso: sealing the client secret: %w", err)
		}
		sealed = v
	}
	_, err := s.db.ExecContext(ctx, s.q.save,
		set.Enabled, set.Issuer, set.ClientID, sealed, set.ButtonLabel,
		strings.Join(set.Scopes, " "), s.timeArg(set.UpdatedAt), set.UpdatedBy)
	if err != nil {
		return fmt.Errorf("sqlsso: saving SSO settings: %w", err)
	}
	return nil
}

// timeArg encodes a timestamp for the dialect, exactly like sqlstore.
func (s *Store) timeArg(t time.Time) any {
	if s.d == sqlstore.SQLite {
		return t.Unix() // whole seconds: what an INTEGER column round-trips
	}
	return t
}

// toTime decodes what either dialect hands back for a timestamp column.
func toTime(v any) (time.Time, error) {
	switch t := v.(type) {
	case time.Time: // Postgres driver
		return t.UTC(), nil
	case int64: // SQLite unix seconds
		return time.Unix(t, 0).UTC(), nil
	default:
		return time.Time{}, fmt.Errorf("sqlsso: cannot read %T as a timestamp", v)
	}
}
