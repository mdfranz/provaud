package store

import (
	"context"
	"errors"
	"path/filepath"
	"time"
)

// Run summarizes one execution of provaud.
type Run struct {
	RunID      string
	StartedAt  time.Time
	FinishedAt *time.Time
	Version    string
	Outcome    string
}

// RequestRecord describes a single outbound HTTP attempt to a provider API.
type RequestRecord struct {
	RunID         string
	Target        string
	Provider      string
	OrgID         string
	StartedAt     time.Time
	Method        string
	Host          string
	Path          string
	Params        string
	Attempt       int
	StatusCode    int
	DurationMS    int64
	ResponseBytes int64
	ErrorCode     string
}

// StateStore persists runs and outbound provider API request records.
type StateStore interface {
	StartRun(ctx context.Context, run Run) error
	FinishRun(ctx context.Context, runID string, finishedAt time.Time, outcome string) error
	RecordRequest(ctx context.Context, rec RequestRecord) error
	SetTargetOrgID(ctx context.Context, runID, target, orgID string) error
	Close() error
}

// DBPath resolves the SQLite database path using an explicit stateDir (the
// --state-dir flag), then PROVAUD_DB, then $XDG_STATE_HOME/provaud/provaud.db, then ~/.local/state/provaud/provaud.db.
func DBPath(stateDir string, getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	if stateDir != "" {
		return filepath.Join(stateDir, "provaud.db"), nil
	}
	if p := getenv("PROVAUD_DB"); p != "" {
		return p, nil
	}
	// The XDG spec says to ignore a relative XDG_STATE_HOME.
	if d := getenv("XDG_STATE_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "provaud", "provaud.db"), nil
	}
	if home := getenv("HOME"); home != "" {
		return filepath.Join(home, ".local", "state", "provaud", "provaud.db"), nil
	}
	return "", errors.New("cannot locate the state database: set PROVAUD_DB or --state-dir")
}
