// Package cli parses arguments and formats results.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/logging"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/store"
)

const usage = `usage: provaud audit [target|provider] [flags]

Audits provider API keys. Read-only.

  openrouter   needs OPENROUTER_MANAGEMENT_KEY
  anthropic    needs ANTHROPIC_ADMIN_KEY (a Console Admin key)
  openai       needs OPENAI_ADMIN_KEY (an Admin API key)

  --config FILE              path to JSON config file (default: $XDG_CONFIG_HOME/provaud/config.json)
  --stale-days N             flag keys idle for more than N days (default 30)
  --max-age-days N           flag keys created more than N days ago (default 90)
  --expiry-days N            flag keys expiring within N days (default 14)
  --usage-lookback-days N|max
                             days of Anthropic usage history to read, or "max"
                             (default: at least 90, covering --stale-days)
  --state-dir DIR            store snapshots and the request database under DIR
                             (default: XDG state directory)
  --json                     print the full report as JSON
`

type options struct {
	selector      string
	configPath    string
	thresholds    model.Thresholds
	usageLookback int
	stateDir      string
	json          bool
}

func parse(args []string) (options, error) {
	var o options
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		return o, flag.ErrHelp
	}
	if len(args) < 1 || args[0] != "audit" {
		return o, errors.New("unknown command")
	}
	rest := args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		o.selector = rest[0]
		rest = rest[1:]
	}
	fs := flag.NewFlagSet("provaud", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.configPath, "config", "", "")
	fs.IntVar(&o.thresholds.StaleDays, "stale-days", 30, "")
	fs.IntVar(&o.thresholds.MaxAgeDays, "max-age-days", 90, "")
	fs.IntVar(&o.thresholds.ExpiryDays, "expiry-days", 14, "")
	var usageLookbackStr string
	fs.StringVar(&usageLookbackStr, "usage-lookback-days", "", "")
	fs.StringVar(&o.stateDir, "state-dir", "", "")
	fs.BoolVar(&o.json, "json", false, "")
	if err := fs.Parse(rest); err != nil {
		return o, err
	}
	if o.selector == "" && fs.NArg() == 1 {
		o.selector = fs.Arg(0)
	} else if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	// The upper bound keeps the value within a time.Duration.
	for _, n := range []int{o.thresholds.StaleDays, o.thresholds.MaxAgeDays, o.thresholds.ExpiryDays} {
		if n < 0 || n > 36500 {
			return o, errors.New("day thresholds must be between 0 and 36500")
		}
	}
	if usageLookbackStr != "" {
		if strings.EqualFold(usageLookbackStr, "max") {
			o.usageLookback = app.UsageLookbackMax
		} else {
			n, err := strconv.Atoi(usageLookbackStr)
			if err != nil {
				return o, fmt.Errorf("invalid --usage-lookback-days %q: expected a positive integer or \"max\"", usageLookbackStr)
			}
			if n <= 0 || n > 36500 {
				return o, errors.New("--usage-lookback-days must be between 1 and 36500, or \"max\"")
			}
			minNeeded := app.UsageLookbackMin(o.thresholds.StaleDays)
			if n < minNeeded {
				return o, fmt.Errorf("--usage-lookback-days (%d) must be at least %d (--stale-days + 3 to cover analytics lag), or \"max\"", n, minNeeded)
			}
			o.usageLookback = n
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
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	opts, err := parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		_, _ = fmt.Fprint(env.Stdout, usage)
		return 0
	case err != nil:
		_, _ = fmt.Fprintf(env.Stderr, "provaud: %v\n%s", err, usage)
		return 2
	}
	targets, fromConfig, err := config.LoadOrImplicit(opts.configPath, env.Getenv)
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "provaud:", err)
		return 1
	}
	selected, err := config.Select(targets, fromConfig, opts.selector)
	if err != nil {
		if errors.Is(err, config.ErrUnknownTarget) && !fromConfig {
			_, _ = fmt.Fprintf(env.Stderr, "provaud: %v\n%s", err, usage)
			return 2
		}
		_, _ = fmt.Fprintln(env.Stderr, "provaud:", err)
		return 1
	}
	multi := opts.selector == "" || len(selected) > 1
	if err := runAudit(ctx, opts, selected, multi, env); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "provaud:", err)
		return 1
	}
	return 0
}

func runAudit(ctx context.Context, opts options, targets []config.Target, multi bool, env Env) (err error) {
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
	if opts.usageLookback != 0 {
		o.UsageLookbackDays = opts.usageLookback
	}
	o.StateDir, err = config.StateDir(opts.stateDir, env.Getenv)
	if err != nil {
		return err
	}
	if o.Store == nil {
		dbPath, err := store.DBPath(opts.stateDir, env.Getenv)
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
	if !multi {
		report, err := app.AuditTarget(ctx, targets[0], opts.thresholds, o)
		if err != nil {
			return err
		}
		if opts.json {
			return writeJSON(env.Stdout, report)
		}
		return writeText(env.Stdout, report)
	}

	multiReport := app.AuditTargets(ctx, targets, opts.thresholds, o)
	if opts.json {
		if err := writeMultiJSON(env.Stdout, multiReport); err != nil {
			return err
		}
	} else {
		if err := writeMultiText(env.Stdout, multiReport); err != nil {
			return err
		}
	}
	failed := 0
	for _, res := range multiReport.Targets {
		if res.Error != "" {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d targets failed", failed, len(multiReport.Targets))
	}
	return nil
}

func buildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}
	return info.Main.Version
}
