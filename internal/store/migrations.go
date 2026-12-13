package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int
	name    string
	stmts   []string
}

var migrations = []migration{
	{
		version: 1,
		name:    "initial_runs_and_requests",
		stmts: []string{
			`CREATE TABLE runs (
				run_id TEXT PRIMARY KEY,
				started_at TEXT NOT NULL,
				finished_at TEXT,
				version TEXT NOT NULL,
				outcome TEXT NOT NULL
			)`,
			`CREATE TABLE requests (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				run_id TEXT NOT NULL REFERENCES runs(run_id),
				target TEXT NOT NULL,
				provider TEXT NOT NULL,
				org_id TEXT NOT NULL DEFAULT '',
				started_at TEXT NOT NULL,
				method TEXT NOT NULL,
				host TEXT NOT NULL,
				path TEXT NOT NULL,
				params TEXT NOT NULL DEFAULT '',
				attempt INTEGER NOT NULL,
				status_code INTEGER NOT NULL DEFAULT 0,
				duration_ms INTEGER NOT NULL,
				response_bytes INTEGER NOT NULL DEFAULT 0,
				error_code TEXT NOT NULL DEFAULT ''
			)`,
			`CREATE INDEX idx_requests_run_id ON requests(run_id)`,
			`CREATE INDEX idx_requests_started_at ON requests(started_at)`,
		},
	},
}

func migrate(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("ensure schema_migrations table: %w", err)
	}

	var current int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&current); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}

	latest := migrations[len(migrations)-1].version
	if current > latest {
		return fmt.Errorf("state database schema version %d is newer than supported version %d", current, latest)
	}

	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		if err := applyMigration(ctx, db, m); err != nil {
			return fmt.Errorf("apply migration %d (%s): %w", m.version, m.name, err)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, m migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for _, stmt := range m.stmts {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	appliedAt := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
		m.version, m.name, appliedAt,
	); err != nil {
		return err
	}
	return tx.Commit()
}
