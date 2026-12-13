// Package logging writes JSON records to a local file, never to stdout, and
// records every provider request through a shared http.RoundTripper.
package logging

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Path returns the log file location: PROVAUD_LOG_PATH, else
// $XDG_STATE_HOME/provaud/provaud.log, else ~/.local/state/provaud/provaud.log.
func Path(getenv func(string) string) (string, error) {
	if p := getenv("PROVAUD_LOG_PATH"); p != "" {
		return p, nil
	}
	// The XDG spec says to ignore a relative XDG_STATE_HOME.
	if d := getenv("XDG_STATE_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "provaud", "provaud.log"), nil
	}
	if home := getenv("HOME"); home != "" {
		return filepath.Join(home, ".local", "state", "provaud", "provaud.log"), nil
	}
	return "", errors.New("cannot locate the log file: set PROVAUD_LOG_PATH")
}

// Open appends JSON records to path. level is debug, info (default), warn or
// error. Missing directories are created 0700 and a new file 0600.
func Open(path, level string) (*slog.Logger, io.Closer, error) {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "", "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, nil, fmt.Errorf("unknown log level %q", level)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, fmt.Errorf("log directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open log: %w", err)
	}
	return slog.New(slog.NewJSONHandler(f, &slog.HandlerOptions{Level: lvl})), f, nil
}

// NewRunID returns a random identifier that ties a run's records together.
func NewRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read does not fail.
	return hex.EncodeToString(b[:])
}

// Transport logs one record per HTTP attempt. It never logs headers or bodies.
type Transport struct {
	Base http.RoundTripper
	Log  *slog.Logger
}

// RoundTrip implements http.RoundTripper.
func (t Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	start := time.Now()
	resp, err := base.RoundTrip(req)
	attrs := []any{
		"method", req.Method,
		"host", req.URL.Host,
		"path", req.URL.Path,
		"params", req.URL.RawQuery,
		"duration_ms", time.Since(start).Milliseconds(),
	}
	if err != nil {
		t.Log.Warn("provider request failed", append(attrs, "error", err.Error())...)
		return nil, err
	}
	t.Log.Info("provider request", append(attrs, "status_code", resp.StatusCode)...)
	return resp, nil
}
