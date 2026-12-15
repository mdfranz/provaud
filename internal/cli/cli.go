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
	"github.com/mdfranz/provaud/internal/provider/openai"
	"github.com/mdfranz/provaud/internal/store"
)

const usage = `usage: provaud audit [target|provider] [flags]
       provaud list <target|provider> <object> [flags]
       provaud get <target|provider> <object> <id|name> [flags]

audit checks provider API keys and, with --state, reports changes since the last audit. list
shows every object of one kind and get shows one. Read-only.

objects: keys, workspaces (or projects), users, and for get openai only, case
(a safety enforcement case ID, C-...; cases cannot be listed)

  openrouter   needs OPENROUTER_MANAGEMENT_KEY
  anthropic    needs ANTHROPIC_ADMIN_KEY (a Console Admin key)
  openai       needs OPENAI_ADMIN_KEY (an Admin API key); get openai case needs
               OPENAI_SAFETY_KEY (a restricted key with Safety: Read) instead

  --config FILE              path to JSON config file (default: $XDG_CONFIG_HOME/provaud/config.json)
  --stale-days N             flag keys idle for more than N days (default 30)
  --max-age-days N           flag keys created more than N days ago (default 90)
  --expiry-days N            flag keys expiring within N days (default 14)
  --usage-lookback-days N|max
                             days of Anthropic usage history to read, or "max"
                             (default: at least 90, covering --stale-days)
  --state                    save snapshots (audit only) and record runs and requests in provaud.db
  --state-dir DIR            store snapshots and the request database under DIR (requires --state;
                             default: XDG state directory)
  --json                     print the result as JSON

The --stale-days, --max-age-days and --expiry-days flags apply to audit only.
`

// Commands.
const (
	cmdAudit = "audit"
	cmdList  = "list"
	cmdGet   = "get"
)

type options struct {
	command       string
	object        object
	query         string // the ID or name get looks for
	selector      string
	configPath    string
	thresholds    model.Thresholds
	usageLookback int
	state         bool
	stateDir      string
	json          bool
}

func parse(args []string) (options, error) {
	var o options
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		return o, flag.ErrHelp
	}
	if len(args) < 1 || (args[0] != cmdAudit && args[0] != cmdList && args[0] != cmdGet) {
		return o, errors.New("unknown command")
	}
	o.command = args[0]
	o.thresholds = model.Thresholds{StaleDays: 30, MaxAgeDays: 90, ExpiryDays: 14}
	fs := flag.NewFlagSet("provaud", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.configPath, "config", "", "")
	if o.command == cmdAudit {
		fs.IntVar(&o.thresholds.StaleDays, "stale-days", o.thresholds.StaleDays, "")
		fs.IntVar(&o.thresholds.MaxAgeDays, "max-age-days", o.thresholds.MaxAgeDays, "")
		fs.IntVar(&o.thresholds.ExpiryDays, "expiry-days", o.thresholds.ExpiryDays, "")
	} else {
		// list and get judge nothing as stale, so no threshold limits how short
		// --usage-lookback-days may be.
		o.thresholds.StaleDays = 0
	}
	var usageLookbackStr string
	fs.StringVar(&usageLookbackStr, "usage-lookback-days", "", "")
	fs.BoolVar(&o.state, "state", false, "")
	fs.StringVar(&o.stateDir, "state-dir", "", "")
	fs.BoolVar(&o.json, "json", false, "")
	positional, err := parseInterleaved(fs, args[1:])
	if err != nil {
		return o, err
	}
	if err := o.setPositional(positional); err != nil {
		return o, err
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
				if o.command != cmdAudit {
					return o, fmt.Errorf("--usage-lookback-days (%d) must be at least %d to cover analytics lag, or \"max\"", n, minNeeded)
				}
				return o, fmt.Errorf("--usage-lookback-days (%d) must be at least %d (--stale-days + 3 to cover analytics lag), or \"max\"", n, minNeeded)
			}
			o.usageLookback = n
		}
	}
	if o.stateDir != "" && !o.state {
		return o, errors.New("--state-dir requires --state")
	}
	return o, nil
}

// parseInterleaved parses flags wherever they appear and returns the other
// arguments in order.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		// After "--", nothing is a flag.
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(positional, rest...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

func (o *options) setPositional(args []string) error {
	want := 1 // audit takes an optional selector
	switch o.command {
	case cmdList:
		want = 2
	case cmdGet:
		want = 3
	}
	if len(args) > want {
		return fmt.Errorf("unexpected argument %q", args[want])
	}
	if o.command != cmdAudit && len(args) < want {
		if o.command == cmdList {
			return errors.New("list needs a target or provider and an object")
		}
		return errors.New("get needs a target or provider, an object and an ID or name")
	}
	if len(args) > 0 {
		o.selector = args[0]
	}
	if len(args) > 1 {
		obj, ok := parseObject(args[1])
		if !ok {
			return fmt.Errorf("unknown object %q", args[1])
		}
		o.object = obj
	}
	if len(args) > 2 {
		o.query = args[2]
	}
	if o.command != cmdAudit && (o.selector == "" || (o.command == cmdGet && o.query == "")) {
		return errors.New("arguments must not be empty")
	}
	if o.object == objectCases {
		if o.command == cmdList {
			return errors.New("safety cases cannot be listed: use get <target|provider> case <id>")
		}
		if !openai.ValidCaseID(o.query) {
			return fmt.Errorf("invalid safety case ID %q", o.query)
		}
	}
	return nil
}

// Env is the process environment, injectable for tests.
type Env struct {
	Getenv         func(string) string
	Stdout, Stderr io.Writer
	// App overrides collection dependencies in tests.
	App app.Options
}

// Run executes a command and returns the process exit code: 0 when it ran (with
// or without findings), 1 on failure or when get finds nothing, 2 on bad usage.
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
	if err := execute(ctx, opts, selected, multi, env); err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "provaud:", err)
		return 1
	}
	return 0
}

func execute(ctx context.Context, opts options, targets []config.Target, multi bool, env Env) (err error) {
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
	// Only audit with --state keeps snapshots; list and get never save or
	// compare them. Without --state, no snapshot or request database is used.
	o.StateDir = ""
	if opts.state && opts.command == cmdAudit {
		o.StateDir, err = config.StateDir(opts.stateDir, env.Getenv)
		if err != nil {
			return err
		}
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if opts.state {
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
	} else {
		o.Store = nil
	}
	if opts.object == objectCases {
		return writeCases(env.Stdout, opts, app.LookupSafetyCases(ctx, targets, opts.query, o))
	}
	if !multi {
		report, err := app.AuditTarget(ctx, targets[0], opts.thresholds, o)
		if err != nil {
			return err
		}
		if opts.command != cmdAudit {
			return writeInventory(env.Stdout, opts, []model.TargetResult{
				{Target: targets[0].Name, Provider: targets[0].Provider, Report: &report},
			})
		}
		if opts.json {
			return writeJSON(env.Stdout, report)
		}
		return writeText(env.Stdout, report)
	}

	multiReport := app.AuditTargets(ctx, targets, opts.thresholds, o)
	if opts.command != cmdAudit {
		if err := writeInventory(env.Stdout, opts, multiReport.Targets); err != nil {
			return err
		}
	} else if opts.json {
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
