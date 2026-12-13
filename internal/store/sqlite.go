package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// SQLiteStore persists runs and outbound provider requests in SQLite.
type SQLiteStore struct {
	db   *sql.DB
	path string
}

// OpenSQLite opens (creating if needed) a private 0600 SQLite database at path
// inside a 0700 parent directory and runs pending schema migrations.
func OpenSQLite(path string) (*SQLiteStore, error) {
	if path == "" {
		return nil, errors.New("state database path is empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, fmt.Errorf("create state database directory: %w", err)
	}
	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create state database file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod state database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close initial database file: %w", err)
	}

	dsn := (&url.URL{
		Scheme:   "file",
		Path:     absPath,
		RawQuery: "_busy_timeout=5000&_foreign_keys=on&_journal_mode=WAL&_txlock=immediate",
	}).String()
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping state database: %w", err)
	}
	if err := migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	for _, p := range []string{absPath, absPath + "-wal", absPath + "-shm"} {
		if err := chmodPrivateIfExists(p); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return &SQLiteStore{db: db, path: absPath}, nil
}

func chmodPrivateIfExists(path string) error {
	err := os.Chmod(path, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("chmod %s: %w", filepath.Base(path), err)
	}
	return nil
}

// StartRun inserts an initial run row.
func (s *SQLiteStore) StartRun(ctx context.Context, run Run) error {
	var finished sql.NullString
	if run.FinishedAt != nil {
		finished = sql.NullString{String: run.FinishedAt.UTC().Format(time.RFC3339Nano), Valid: true}
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO runs (run_id, started_at, finished_at, version, outcome) VALUES (?, ?, ?, ?, ?)`,
		run.RunID, run.StartedAt.UTC().Format(time.RFC3339Nano), finished, run.Version, run.Outcome,
	)
	if err != nil {
		return fmt.Errorf("insert run: %w", err)
	}
	return nil
}

// FinishRun updates the completion timestamp and outcome for runID.
func (s *SQLiteStore) FinishRun(ctx context.Context, runID string, finishedAt time.Time, outcome string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE runs SET finished_at = ?, outcome = ? WHERE run_id = ?`,
		finishedAt.UTC().Format(time.RFC3339Nano), outcome, runID,
	)
	if err != nil {
		return fmt.Errorf("finish run: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("finish run rows affected: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("finish run %q: run not found", runID)
	}
	return nil
}

// RecordRequest appends one outbound HTTP attempt record.
func (s *SQLiteStore) RecordRequest(ctx context.Context, rec RequestRecord) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO requests (
			run_id, target, provider, org_id, started_at, method, host, path, params,
			attempt, status_code, duration_ms, response_bytes, error_code
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.RunID, rec.Target, rec.Provider, rec.OrgID, rec.StartedAt.UTC().Format(time.RFC3339Nano),
		rec.Method, rec.Host, rec.Path, rec.Params, rec.Attempt, rec.StatusCode,
		rec.DurationMS, rec.ResponseBytes, rec.ErrorCode,
	)
	if err != nil {
		return fmt.Errorf("insert request: %w", err)
	}
	return nil
}

// SetTargetOrgID backfills org_id for prior requests made for a target in runID.
func (s *SQLiteStore) SetTargetOrgID(ctx context.Context, runID, target, orgID string) error {
	if orgID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE requests SET org_id = ? WHERE run_id = ? AND target = ? AND org_id = ''`,
		orgID, runID, target,
	)
	if err != nil {
		return fmt.Errorf("update target org_id: %w", err)
	}
	return nil
}

// Runs returns all recorded runs ordered by started_at.
func (s *SQLiteStore) Runs(ctx context.Context) ([]Run, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT run_id, started_at, finished_at, version, outcome FROM runs ORDER BY started_at, run_id`,
	)
	if err != nil {
		return nil, fmt.Errorf("query runs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Run
	for rows.Next() {
		var r Run
		var started string
		var finished sql.NullString
		if err := rows.Scan(&r.RunID, &started, &finished, &r.Version, &r.Outcome); err != nil {
			return nil, fmt.Errorf("scan run: %w", err)
		}
		t, err := time.Parse(time.RFC3339Nano, started)
		if err != nil {
			return nil, fmt.Errorf("parse started_at: %w", err)
		}
		r.StartedAt = t
		if finished.Valid {
			ft, err := time.Parse(time.RFC3339Nano, finished.String)
			if err != nil {
				return nil, fmt.Errorf("parse finished_at: %w", err)
			}
			r.FinishedAt = &ft
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate runs: %w", err)
	}
	return out, nil
}

// Requests returns all recorded request attempts for runID ordered by insertion id.
func (s *SQLiteStore) Requests(ctx context.Context, runID string) ([]RequestRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT run_id, target, provider, org_id, started_at, method, host, path, params,
		        attempt, status_code, duration_ms, response_bytes, error_code
		 FROM requests WHERE run_id = ? ORDER BY id`,
		runID,
	)
	if err != nil {
		return nil, fmt.Errorf("query requests: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []RequestRecord
	for rows.Next() {
		var r RequestRecord
		var started string
		if err := rows.Scan(
			&r.RunID, &r.Target, &r.Provider, &r.OrgID, &started,
			&r.Method, &r.Host, &r.Path, &r.Params, &r.Attempt,
			&r.StatusCode, &r.DurationMS, &r.ResponseBytes, &r.ErrorCode,
		); err != nil {
			return nil, fmt.Errorf("scan request: %w", err)
		}
		t, err := time.Parse(time.RFC3339Nano, started)
		if err != nil {
			return nil, fmt.Errorf("parse request started_at: %w", err)
		}
		r.StartedAt = t
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate requests: %w", err)
	}
	return out, nil
}

// Close checkpoints the WAL (best effort), closes the database, and ensures private permissions.
func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	err := s.db.Close()
	for _, p := range []string{s.path, s.path + "-wal", s.path + "-shm"} {
		_ = chmodPrivateIfExists(p)
	}
	return err
}
