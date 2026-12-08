package db

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// OpenSQLite opens a pure-Go SQLite database configured for safe single-writer WAL concurrency.
func OpenSQLite(path string) (*sql.DB, error) {
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	dsn := path
	if path != ":memory:" && !strings.Contains(path, "?") {
		dsn = path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sql.Open: %w", err)
	}
	// Single writer pool avoids SQLITE_BUSY under concurrent goroutines (M6).
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if path == ":memory:" {
		for _, pragma := range []string{
			"PRAGMA busy_timeout = 5000;",
			"PRAGMA foreign_keys = ON;",
		} {
			if _, err := db.Exec(pragma); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("exec %s: %w", pragma, err)
			}
		}
	}

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("db ping: %w", err)
	}
	return db, nil
}

// VacuumInto creates a consistent hot backup snapshot of the SQLite database.
func VacuumInto(ctx context.Context, db *sql.DB, destPath string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o750); err != nil {
		return err
	}
	_ = os.Remove(destPath)
	escaped := strings.ReplaceAll(destPath, "'", "''")
	_, err := db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped))
	return err
}

// EnsureColumns idempotently adds missing columns to an existing SQLite table.
func EnsureColumns(sqldb *sql.DB, table string, cols []struct{ Name, Def string }) error {
	rows, err := sqldb.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return fmt.Errorf("pragma table_info(%s): %w", table, err)
	}
	existing := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		existing[strings.ToLower(name)] = true
	}
	_ = rows.Close()

	for _, c := range cols {
		if existing[strings.ToLower(c.Name)] {
			continue
		}
		stmt := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, c.Name, c.Def)
		if _, err := sqldb.Exec(stmt); err != nil {
			return fmt.Errorf("alter %s add %s: %w", table, c.Name, err)
		}
	}
	return nil
}
