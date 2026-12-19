package tui

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/testrouter"
)

type mainResult struct {
	code        int
	out, errOut string
	cfg         *Config
	logPath     string
}

// runMain runs Main with a throwaway log and config directory. Interactive is
// forced on unless the test says otherwise.
func runMain(t *testing.T, args []string, env map[string]string, tweak func(*Env)) mainResult {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "provaud.log")
	full := map[string]string{"PROVAUD_LOG_PATH": logPath, "XDG_CONFIG_HOME": dir, "XDG_STATE_HOME": dir}
	for k, v := range env {
		full[k] = v
	}
	var out, errOut bytes.Buffer
	var got *Config
	e := Env{
		Getenv: func(k string) string { return full[k] },
		Stdout: &out, Stderr: &errOut,
		Interactive: func() bool { return true },
		Start: func(_ context.Context, cfg Config, _ Env) error {
			got = &cfg
			return nil
		},
	}
	if tweak != nil {
		tweak(&e)
	}
	code := Main(context.Background(), args, e)
	return mainResult{code: code, out: out.String(), errOut: errOut.String(), cfg: got, logPath: logPath}
}

var allKeys = map[string]string{
	config.OpenRouterKeyVar: "or-EXAMPLE", config.AnthropicKeyVar: "ant-EXAMPLE", config.OpenAIKeyVar: "oa-EXAMPLE",
}

func TestMainDiscoversEveryConfiguredProvider(t *testing.T) {
	r := runMain(t, nil, allKeys, nil)
	if r.code != 0 || r.cfg == nil || len(r.cfg.Targets) != 3 {
		t.Fatalf("code=%d err=%q cfg=%+v", r.code, r.errOut, r.cfg)
	}
	r = runMain(t, nil, map[string]string{config.AnthropicKeyVar: "ant-EXAMPLE"}, nil)
	if r.cfg == nil || len(r.cfg.Targets) != 1 || r.cfg.Targets[0].Provider != "anthropic" {
		t.Errorf("only the provider whose variable is set should load: %+v", r.cfg)
	}
}

func TestMainSelector(t *testing.T) {
	r := runMain(t, []string{"openai"}, allKeys, nil)
	if r.code != 0 || len(r.cfg.Targets) != 1 || r.cfg.Targets[0].Provider != "openai" {
		t.Errorf("selector should pick one provider: code=%d cfg=%+v", r.code, r.cfg)
	}
	r = runMain(t, []string{"nope"}, allKeys, nil)
	if r.code != 2 || r.cfg != nil || !strings.Contains(r.errOut, "unknown target") {
		t.Errorf("unknown selector: code=%d cfg=%v err=%q", r.code, r.cfg, r.errOut)
	}
}

func TestMainFailsBeforeTheUIWhenThereIsNothingToShow(t *testing.T) {
	r := runMain(t, nil, nil, nil)
	if r.code != 1 || r.cfg != nil || !strings.Contains(r.errOut, "no targets configured") {
		t.Errorf("no targets: code=%d started=%v err=%q", r.code, r.cfg != nil, r.errOut)
	}
}

func TestMainFailsBeforeTheUIWithoutATerminal(t *testing.T) {
	r := runMain(t, nil, allKeys, func(e *Env) { e.Interactive = func() bool { return false } })
	if r.code != 1 || r.cfg != nil || !strings.Contains(r.errOut, "needs a terminal") {
		t.Errorf("no terminal: code=%d started=%v err=%q", r.code, r.cfg != nil, r.errOut)
	}
	// Without the override the check looks at the real files: a pipe, a
	// reader and /dev/null (a character device that is not a terminal).
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = null.Close() }()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pr.Close(); _ = pw.Close() }()
	for name, in := range map[string]any{"devnull": null, "pipe": pr, "reader": strings.NewReader("")} {
		if isTerminal(in) {
			t.Errorf("%s must not count as a terminal", name)
		}
	}
	r = runMain(t, nil, allKeys, func(e *Env) { e.Interactive, e.Stdin, e.Stdout = nil, null, pw })
	if r.code != 1 || r.cfg != nil {
		t.Errorf("redirected stdio: code=%d started=%v", r.code, r.cfg != nil)
	}
}

func TestMainRefusesFlagsOfOtherCommands(t *testing.T) {
	for _, args := range [][]string{
		{"--state"}, {"-state"}, {"--state=true"}, {"--state-dir", "/x"}, {"--state-dir=/x"}, {"--json"}, {"openai", "--json"},
	} {
		r := runMain(t, args, allKeys, nil)
		if r.code != 2 || r.cfg != nil || !strings.Contains(r.errOut, "not supported") {
			t.Errorf("%v: code=%d started=%v err=%q", args, r.code, r.cfg != nil, r.errOut)
		}
	}
}

func TestMainFlagsAndUsage(t *testing.T) {
	r := runMain(t, []string{"--stale-days", "10", "--max-age-days=20", "--expiry-days", "5", "--usage-lookback-days", "30", "anthropic"}, allKeys, nil)
	if r.code != 0 || r.cfg == nil {
		t.Fatalf("code=%d err=%q", r.code, r.errOut)
	}
	if th := r.cfg.Thresholds; th.StaleDays != 10 || th.MaxAgeDays != 20 || th.ExpiryDays != 5 {
		t.Errorf("thresholds = %+v", th)
	}
	if r.cfg.Options.UsageLookbackDays != 30 || len(r.cfg.Targets) != 1 {
		t.Errorf("lookback=%d targets=%d", r.cfg.Options.UsageLookbackDays, len(r.cfg.Targets))
	}
	r = runMain(t, []string{"--usage-lookback-days", "max"}, allKeys, nil)
	if r.cfg == nil || r.cfg.Options.UsageLookbackDays != app.UsageLookbackMax {
		t.Errorf("max lookback not applied: %+v", r.cfg)
	}
	for _, args := range [][]string{{"--usage-lookback-days", "5"}, {"--usage-lookback-days", "x"}, {"--stale-days", "-1"}, {"a", "b"}, {"--bogus"}} {
		if r := runMain(t, args, allKeys, nil); r.code != 2 || r.cfg != nil {
			t.Errorf("%v: code=%d started=%v", args, r.code, r.cfg != nil)
		}
	}
	r = runMain(t, []string{"--help"}, nil, nil)
	if r.code != 0 || !strings.Contains(r.out, "usage: provaud tui") {
		t.Errorf("help: code=%d out=%q", r.code, r.out)
	}
}

// The viewer keeps no state, writes nothing to the terminal outside the UI
// itself, and still logs every provider request to its file.
func TestMainKeepsNoStateAndLogsToFileOnly(t *testing.T) {
	f := newFakes(t)
	base := f.config()
	r := runMain(t, []string{"openrouter"}, map[string]string{config.OpenRouterKeyVar: testrouter.Key}, func(e *Env) {
		e.App = base.Options
		e.Start = func(ctx context.Context, cfg Config, _ Env) error {
			if cfg.Options.StateDir != "" || cfg.Options.Store != nil {
				t.Errorf("the viewer must not be given state: %+v", cfg.Options)
			}
			m := New(ctx, cfg)
			start(t, m)
			if !strings.Contains(plain(m), "or-key-EXAMPLE") {
				t.Errorf("keys not shown:\n%s", plain(m))
			}
			return nil
		}
	})
	if r.code != 0 {
		t.Fatalf("code=%d err=%q", r.code, r.errOut)
	}
	if r.out != "" || r.errOut != "" {
		t.Errorf("nothing may be written to stdout or stderr: out=%q err=%q", r.out, r.errOut)
	}
	body, err := os.ReadFile(r.logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(body)
	for _, want := range []string{`"msg":"run started"`, `"msg":"provider request"`, `"msg":"run finished"`, `"outcome":"ok"`} {
		if !strings.Contains(log, want) {
			t.Errorf("log missing %s:\n%s", want, log)
		}
	}
	for _, secret := range []string{testrouter.Key} {
		if strings.Contains(log, secret) {
			t.Errorf("log contains a credential value")
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(r.logPath), "provaud.db")); err == nil {
		t.Error("the viewer must not create a request database")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(r.logPath), "snapshots")); err == nil {
		t.Error("the viewer must not save snapshots")
	}
}
