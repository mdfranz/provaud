package app

import (
	"io"
	"log/slog"

	"github.com/mdfranz/provaud/internal/logging"
)

// Session is what every front end needs before it collects anything: the
// request log, a run ID and the collection options that carry them.
type Session struct {
	// Options is the caller's base options with Getenv, Log and RunID set.
	Options Options
	Log     *slog.Logger
	RunID   string

	closer io.Closer
}

// OpenSession opens the request log (written whether or not state is kept),
// starts a run and records that it started. Call Finish when the run ends.
func OpenSession(getenv func(string) string, base Options) (*Session, error) {
	path, err := logging.Path(getenv)
	if err != nil {
		return nil, err
	}
	log, closer, err := logging.Open(path, getenv("PROVAUD_LOG_LEVEL"))
	if err != nil {
		return nil, err
	}
	runID := logging.NewRunID()
	log = log.With("run_id", runID)
	log.Info("run started")
	o := base
	o.Getenv, o.Log, o.RunID = getenv, log, runID
	return &Session{Options: o, Log: log, RunID: runID, closer: closer}, nil
}

// Finish records how the run ended and closes the log. err is the run's
// outcome: nil for success.
func (s *Session) Finish(err error) {
	if err != nil {
		s.Log.Error("run finished", "outcome", "error", "error", err.Error())
	} else {
		s.Log.Info("run finished", "outcome", "ok")
	}
	_ = s.closer.Close() // records are written unbuffered
}
