// Package tui is the read-only terminal viewer behind `provaud tui`. It runs
// the same collection as audit, one target at a time, and shows the keys.
package tui

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/term"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
)

const usage = `usage: provaud tui [target|provider] [flags]

tui browses the keys of every configured target in a terminal. It is a viewer:
it keeps no snapshots and no request database. Read-only.

  --config FILE              path to JSON config file (default: $XDG_CONFIG_HOME/provaud/config.json)
  --stale-days N             flag keys idle for more than N days (default 30)
  --max-age-days N           flag keys created more than N days ago (default 90)
  --expiry-days N            flag keys expiring within N days (default 14)
  --usage-lookback-days N|max
                             days of Anthropic usage history to read, or "max"
                             (default: at least 90, covering --stale-days)

Keys: tab/shift+tab or 1-9 switch tabs, up/down move, enter or d opens the selected
key, c shows what the credential could and could not see, / searches (esc clears,
enter keeps), f cycles status filter, F cycles findings filter, s cycles sort,
esc goes back, r refreshes this target (all targets on the All tab), R refreshes
every target, q quits.
`

// Env is what Main needs from its process.
type Env struct {
	Getenv         func(string) string
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	// App overrides collection dependencies in tests.
	App app.Options
	// Interactive reports whether the UI can run on a terminal. Nil checks
	// that Stdin and Stdout are both terminals.
	Interactive func() bool
	// Start runs the UI. Nil starts Bubble Tea on Stdin and Stdout.
	Start func(ctx context.Context, cfg Config, env Env) error
}

func (e Env) interactive() bool {
	if e.Interactive != nil {
		return e.Interactive()
	}
	return isTerminal(e.Stdin) && isTerminal(e.Stdout)
}

// isTerminal reports whether v is an open terminal. /dev/null is a character
// device but not a terminal, so the mode bits alone are not enough.
func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	return ok && term.IsTerminal(f.Fd())
}

type options struct {
	selector      string
	configPath    string
	thresholds    model.Thresholds
	usageLookback int
}

// refused flags belong to audit, list and get; the viewer saves nothing.
var refused = map[string]string{
	"state":     "--state is not supported: provaud tui never saves snapshots or records requests",
	"state-dir": "--state-dir is not supported: provaud tui never saves snapshots or records requests",
	"json":      "--json is not supported: provaud tui is interactive",
}

func parse(args []string) (options, error) {
	var o options
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		return o, flag.ErrHelp
	}
	o.thresholds = model.Thresholds{StaleDays: 30, MaxAgeDays: 90, ExpiryDays: 14}
	fs := flag.NewFlagSet("provaud tui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.configPath, "config", "", "")
	fs.IntVar(&o.thresholds.StaleDays, "stale-days", o.thresholds.StaleDays, "")
	fs.IntVar(&o.thresholds.MaxAgeDays, "max-age-days", o.thresholds.MaxAgeDays, "")
	fs.IntVar(&o.thresholds.ExpiryDays, "expiry-days", o.thresholds.ExpiryDays, "")
	var lookback string
	fs.StringVar(&lookback, "usage-lookback-days", "", "")

	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if msg, bad := refused[name]; bad {
			return o, errors.New(msg)
		}
	}

	var positional []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return o, err
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		positional = append(positional, rest[0])
		rest = rest[1:]
	}
	if len(positional) > 1 {
		return o, errors.New("tui takes at most one target or provider")
	}
	if len(positional) == 1 {
		o.selector = positional[0]
	}
	// The upper bound keeps the value within a time.Duration.
	for _, n := range []int{o.thresholds.StaleDays, o.thresholds.MaxAgeDays, o.thresholds.ExpiryDays} {
		if n < 0 || n > 36500 {
			return o, errors.New("day thresholds must be between 0 and 36500")
		}
	}
	if lookback != "" {
		if strings.EqualFold(lookback, "max") {
			o.usageLookback = app.UsageLookbackMax
		} else {
			n, err := strconv.Atoi(lookback)
			if err != nil {
				return o, fmt.Errorf("invalid --usage-lookback-days %q: expected a positive integer or \"max\"", lookback)
			}
			if n <= 0 || n > 36500 {
				return o, errors.New("--usage-lookback-days must be between 1 and 36500, or \"max\"")
			}
			if min := app.UsageLookbackMin(o.thresholds.StaleDays); n < min {
				return o, fmt.Errorf("--usage-lookback-days (%d) must be at least %d (--stale-days + 3 to cover analytics lag), or \"max\"", n, min)
			}
			o.usageLookback = n
		}
	}
	return o, nil
}

// Main runs `provaud tui` and returns the process exit code: 0 when the UI ran
// and was closed, 1 on failure, 2 on bad usage. It fails before the terminal is
// taken over when there is nothing to show or no terminal to show it on.
func Main(ctx context.Context, args []string, env Env) int {
	if env.Getenv == nil {
		env.Getenv = func(string) string { return "" }
	}
	if env.Stdout == nil {
		env.Stdout = io.Discard
	}
	if env.Stderr == nil {
		env.Stderr = io.Discard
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
	if !env.interactive() {
		_, _ = fmt.Fprintln(env.Stderr, "provaud: tui needs a terminal on both stdin and stdout; use audit or list for scripts")
		return 1
	}

	sess, err := app.OpenSession(env.Getenv, env.App)
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "provaud:", err)
		return 1
	}
	o := sess.Options
	if opts.usageLookback != 0 {
		o.UsageLookbackDays = opts.usageLookback
	}
	start := env.Start
	if start == nil {
		start = run
	}
	err = start(ctx, Config{Targets: selected, Thresholds: opts.thresholds, Options: o}, env)
	sess.Finish(err)
	if err != nil {
		_, _ = fmt.Fprintln(env.Stderr, "provaud:", err)
		return 1
	}
	return 0
}

// run shows the UI until the user quits or ctx ends.
func run(ctx context.Context, cfg Config, env Env) error {
	m := New(ctx, cfg)
	defer m.cancel()
	in := env.Stdin
	if in == nil {
		in = os.Stdin
	}
	out := env.Stdout
	if out == nil {
		out = os.Stdout
	}
	_, err := tea.NewProgram(m, tea.WithContext(ctx), tea.WithInput(in), tea.WithOutput(out)).Run()
	if errors.Is(err, context.Canceled) || errors.Is(err, tea.ErrInterrupted) {
		return nil
	}
	return err
}
