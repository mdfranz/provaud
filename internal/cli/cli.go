// Package cli parses arguments and formats results.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/logging"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/store"
)

const usage = `usage: provaud audit <openrouter|anthropic> [flags]

Audits provider API keys. Read-only.

  openrouter   needs OPENROUTER_MANAGEMENT_KEY
  anthropic    needs ANTHROPIC_ADMIN_KEY (a Console Admin key)

  --stale-days N     flag keys idle for more than N days (openrouter only; default 30)
  --max-age-days N   flag keys created more than N days ago (default 90)
  --expiry-days N    flag keys expiring within N days (default 14)
  --state-dir DIR    store snapshots under DIR (default: XDG state directory)
  --json             print the full report as JSON
`

type options struct {
	provider   string
	thresholds model.Thresholds
	stateDir   string
	json       bool
}

func parse(args []string) (options, error) {
	var o options
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		return o, flag.ErrHelp
	}
	if len(args) < 2 || args[0] != "audit" || (args[1] != "openrouter" && args[1] != "anthropic") {
		return o, errors.New("unknown command")
	}
	o.provider = args[1]
	fs := flag.NewFlagSet("provaud", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.IntVar(&o.thresholds.StaleDays, "stale-days", 30, "")
	fs.IntVar(&o.thresholds.MaxAgeDays, "max-age-days", 90, "")
	fs.IntVar(&o.thresholds.ExpiryDays, "expiry-days", 14, "")
	fs.StringVar(&o.stateDir, "state-dir", "", "")
	fs.BoolVar(&o.json, "json", false, "")
	if err := fs.Parse(args[2:]); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	staleSet := false
	fs.Visit(func(f *flag.Flag) { staleSet = staleSet || f.Name == "stale-days" })
	if staleSet && o.provider == "anthropic" {
		return o, errors.New("--stale-days does not apply to anthropic: it does not report when a key was last used")
	}
	// The upper bound keeps the value within a time.Duration.
	for _, n := range []int{o.thresholds.StaleDays, o.thresholds.MaxAgeDays, o.thresholds.ExpiryDays} {
		if n < 0 || n > 36500 {
			return o, errors.New("day thresholds must be between 0 and 36500")
		}
	}
	return o, nil
}

// Env is the process environment, injectable for tests.
type Env struct {
	Getenv         func(string) string
	Stdout, Stderr io.Writer
	// App overrides collection dependencies in tests.
	App app.Options
}

// Run executes a command and returns the process exit code: 0 when the audit
// ran (with or without findings), 1 on failure, 2 on bad usage.
func Run(ctx context.Context, args []string, env Env) int {
	opts, err := parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		_, _ = fmt.Fprint(env.Stdout, usage)
		return 0
	case err != nil:
		_, _ = fmt.Fprintf(env.Stderr, "provaud: %v\n%s", err, usage)
		return 2
	}
	if err := runAudit(ctx, opts, env); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "provaud:", err)
		return 1
	}
	return 0
}

func runAudit(ctx context.Context, opts options, env Env) (err error) {
	path, err := logging.Path(env.Getenv)
	if err != nil {
		return err
	}
	log, closer, err := logging.Open(path, env.Getenv("PROVAUD_LOG_LEVEL"))
	if err != nil {
		return err
	}
	defer func() { _ = closer.Close() }() // records are written unbuffered
	runID := logging.NewRunID()
	log = log.With("run_id", runID)
	log.Info("run started")
	defer func() {
		if err != nil {
			log.Error("run finished", "outcome", "error", "error", err.Error())
			return
		}
		log.Info("run finished", "outcome", "ok")
	}()

	o := env.App
	o.Getenv, o.Log, o.RunID = env.Getenv, log, runID
	o.StateDir, err = config.StateDir(opts.stateDir, env.Getenv)
	if err != nil {
		return err
	}
	if o.Store == nil {
		dbPath, err := store.DBPath(o.StateDir, env.Getenv)
		if err != nil {
			return err
		}
		st, err := store.OpenSQLite(dbPath)
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		o.Store = st
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if err := o.Store.StartRun(ctx, store.Run{
		RunID:     runID,
		StartedAt: now().UTC(),
		Version:   buildVersion(),
		Outcome:   "running",
	}); err != nil {
		return err
	}
	defer func() {
		outcome := "ok"
		if err != nil {
			outcome = "error"
		}
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if ferr := o.Store.FinishRun(fctx, runID, now().UTC(), outcome); ferr != nil {
			log.Warn("finish run record failed", "error", ferr.Error())
		}
	}()
	audit, target := app.AuditOpenRouter, config.OpenRouter()
	if opts.provider == "anthropic" {
		audit, target = app.AuditAnthropic, config.Anthropic()
	}
	report, err := audit(ctx, target, opts.thresholds, o)
	if err != nil {
		return err
	}
	if opts.json {
		return writeJSON(env.Stdout, report)
	}
	return writeText(env.Stdout, report)
}

func buildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}
	return info.Main.Version
}
