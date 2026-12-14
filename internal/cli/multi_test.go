package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
	"github.com/mdfranz/provaud/internal/provider/openai"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
	"github.com/mdfranz/provaud/internal/testanthropic"
	"github.com/mdfranz/provaud/internal/testopenai"
	"github.com/mdfranz/provaud/internal/testrouter"
)

func writeTempConfig(t *testing.T, dir, rel, content string) string {
	t.Helper()
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLI(t *testing.T, args []string, envMap map[string]string, opts app.Options) result {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(context.Background(), args, Env{
		Getenv: func(k string) string { return envMap[k] },
		Stdout: &out,
		Stderr: &errOut,
		App:    opts,
	})
	return result{code: code, out: out.String(), errOut: errOut.String()}
}

func TestAuditAllImplicitTargets(t *testing.T) {
	orSrv := testrouter.New(t)
	orSrv.Workspaces = []string{"ws-a"}
	orSrv.Keys["ws-a"] = []string{"or-key-1"}

	antSrv := testanthropic.New(t)
	antSrv.OrgID = "org_EXAMPLE_IMPLICIT"
	antSrv.Keys = []map[string]any{exampleKey("key_EXAMPLE_ANT", "ant-key-1", "active", nil)}

	stateHome := t.TempDir()
	env := map[string]string{
		"OPENROUTER_MANAGEMENT_KEY": testrouter.Key,
		"ANTHROPIC_ADMIN_KEY":       testanthropic.Key,
		"XDG_STATE_HOME":            stateHome,
		"XDG_CONFIG_HOME":           t.TempDir(),
	}
	opts := app.Options{
		Now:        func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
		OpenRouter: openrouter.Options{BaseURL: orSrv.URL},
		Anthropic:  anthropic.Options{BaseURL: antSrv.URL, Sleep: func(context.Context, time.Duration) error { return nil }},
	}

	txt := runCLI(t, []string{"audit"}, env, opts)
	if txt.code != 0 {
		t.Fatalf("text exit %d: %s", txt.code, txt.errOut)
	}
	for _, want := range []string{
		"=== anthropic (anthropic), org org_EXAMPLE_IMPLICIT ===",
		"=== openrouter (openrouter) ===",
		"Targets: 2 succeeded, 0 failed",
	} {
		if !strings.Contains(txt.out, want) {
			t.Errorf("text output missing %q:\n%s", want, txt.out)
		}
	}

	js := runCLI(t, []string{"audit", "--json"}, env, opts)
	if js.code != 0 {
		t.Fatalf("json exit %d: %s", js.code, js.errOut)
	}
	var multi model.MultiReport
	if err := json.Unmarshal([]byte(js.out), &multi); err != nil {
		t.Fatalf("decode multi json: %v\n%s", err, js.out)
	}
	if len(multi.Targets) != 2 {
		t.Fatalf("got %d targets, want 2", len(multi.Targets))
	}
	if multi.Targets[0].Report == nil || multi.Targets[0].Report.OrgID != "org_EXAMPLE_IMPLICIT" {
		t.Errorf("anthropic target result: %+v", multi.Targets[0])
	}
	if multi.Targets[1].Report == nil || len(multi.Targets[1].Report.Keys) != 1 {
		t.Errorf("openrouter target result: %+v", multi.Targets[1])
	}
}

func TestMultiOrgConfigIsolationAndSelection(t *testing.T) {
	prodSrv := testanthropic.New(t)
	prodSrv.APIKey = "sk-ant-admin01-EXAMPLE-PROD"
	prodSrv.OrgID = "org_EXAMPLE_PROD"
	prodSrv.Keys = []map[string]any{exampleKey("key_EXAMPLE_PROD_1", "prod-key", "active", nil)}

	resSrv := testanthropic.New(t)
	resSrv.APIKey = "sk-ant-admin01-EXAMPLE-RES"
	resSrv.OrgID = "org_EXAMPLE_RES"
	resSrv.Keys = []map[string]any{exampleKey("key_EXAMPLE_RES_1", "res-key", "active", nil)}

	orSrv := testrouter.New(t)
	orSrv.Workspaces = []string{"ws-a"}
	orSrv.Keys["ws-a"] = []string{"or-key-1"}

	cfgDir := t.TempDir()
	cfgPath := writeTempConfig(t, cfgDir, "config.json", `{
  "targets": [
    {
      "name": "anthropic-prod",
      "provider": "anthropic",
      "expect_org_id": "org_EXAMPLE_PROD",
      "credentials": { "admin": "env://ANTHROPIC_ADMIN_KEY_PROD" }
    },
    {
      "name": "anthropic-research",
      "provider": "anthropic",
      "expect_org_id": "org_EXAMPLE_RES",
      "credentials": { "admin": "env://ANTHROPIC_ADMIN_KEY_RES" }
    },
    {
      "name": "openrouter-main",
      "provider": "openrouter",
      "credentials": { "management": "env://OPENROUTER_KEY_MAIN" }
    }
  ]
}`)

	stateHome := t.TempDir()
	env := map[string]string{
		"ANTHROPIC_ADMIN_KEY_PROD": "sk-ant-admin01-EXAMPLE-PROD",
		"ANTHROPIC_ADMIN_KEY_RES":  "sk-ant-admin01-EXAMPLE-RES",
		"OPENROUTER_KEY_MAIN":      testrouter.Key,
		"XDG_STATE_HOME":           stateHome,
	}
	opts := app.Options{
		Now: func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
		TargetOptions: func(tgt config.Target, base app.Options) app.Options {
			switch tgt.Name {
			case "anthropic-prod":
				base.Anthropic = anthropic.Options{BaseURL: prodSrv.URL, Sleep: func(context.Context, time.Duration) error { return nil }}
			case "anthropic-research":
				base.Anthropic = anthropic.Options{BaseURL: resSrv.URL, Sleep: func(context.Context, time.Duration) error { return nil }}
			case "openrouter-main":
				base.OpenRouter = openrouter.Options{BaseURL: orSrv.URL}
			}
			return base
		},
	}

	// Run all targets twice to verify isolated snapshots per target.
	first := runCLI(t, []string{"audit", "--config", cfgPath, "--state", "--json"}, env, opts)
	if first.code != 0 {
		t.Fatalf("first run exit %d: %s", first.code, first.errOut)
	}
	var multi model.MultiReport
	if err := json.Unmarshal([]byte(first.out), &multi); err != nil {
		t.Fatalf("decode first: %v", err)
	}
	if len(multi.Targets) != 3 {
		t.Fatalf("got %d targets, want 3", len(multi.Targets))
	}
	if multi.Targets[0].Report.OrgID != "org_EXAMPLE_PROD" || multi.Targets[0].Report.Keys[0].OrgID != "org_EXAMPLE_PROD" {
		t.Errorf("prod org_id mismatch: %+v", multi.Targets[0].Report)
	}
	if multi.Targets[1].Report.OrgID != "org_EXAMPLE_RES" || multi.Targets[1].Report.Keys[0].OrgID != "org_EXAMPLE_RES" {
		t.Errorf("research org_id mismatch: %+v", multi.Targets[1].Report)
	}

	second := runCLI(t, []string{"audit", "--config", cfgPath, "--state", "--json"}, env, opts)
	if second.code != 0 {
		t.Fatalf("second run exit %d: %s", second.code, second.errOut)
	}
	var multi2 model.MultiReport
	if err := json.Unmarshal([]byte(second.out), &multi2); err != nil {
		t.Fatalf("decode second: %v", err)
	}
	for _, res := range multi2.Targets {
		if res.Report == nil || res.Report.Changes == nil {
			t.Fatalf("missing changes for %s: %+v", res.Target, res)
		}
		if res.Report.Changes.Status != model.SnapshotCompared || len(res.Report.Changes.Vanished) != 0 || len(res.Report.Changes.New) != 0 {
			t.Errorf("unexpected snapshot diff for %s: %+v", res.Target, res.Report.Changes)
		}
	}

	// Selecting a single target by name emits a single model.Report.
	single := runCLI(t, []string{"audit", "anthropic-prod", "--config", cfgPath, "--json"}, env, opts)
	if single.code != 0 {
		t.Fatalf("single target exit %d: %s", single.code, single.errOut)
	}
	var rep model.Report
	if err := json.Unmarshal([]byte(single.out), &rep); err != nil {
		t.Fatalf("decode single: %v", err)
	}
	if rep.Target != "anthropic-prod" || rep.OrgID != "org_EXAMPLE_PROD" {
		t.Errorf("single report: %+v", rep)
	}

	// Selecting by provider returns only the two anthropic targets.
	byProv := runCLI(t, []string{"audit", "anthropic", "--config", cfgPath, "--json"}, env, opts)
	if byProv.code != 0 {
		t.Fatalf("provider filter exit %d: %s", byProv.code, byProv.errOut)
	}
	var antOnly model.MultiReport
	if err := json.Unmarshal([]byte(byProv.out), &antOnly); err != nil {
		t.Fatalf("decode provider filter: %v", err)
	}
	if len(antOnly.Targets) != 2 || antOnly.Targets[0].Target != "anthropic-prod" || antOnly.Targets[1].Target != "anthropic-research" {
		t.Errorf("unexpected provider filter targets: %+v", antOnly.Targets)
	}
}

func TestDefaultConfigReplacesImplicitAndRejectsLiterals(t *testing.T) {
	xdgConfig := t.TempDir()
	writeTempConfig(t, xdgConfig, filepath.Join("provaud", "config.json"), `{
  "targets": [
    {
      "name": "anthropic-only",
      "provider": "anthropic",
      "credentials": { "admin": "env://ANTHROPIC_ADMIN_KEY_CUSTOM" }
    }
  ]
}`)
	env := map[string]string{
		"XDG_CONFIG_HOME":           xdgConfig,
		"XDG_STATE_HOME":            t.TempDir(),
		"OPENROUTER_MANAGEMENT_KEY": testrouter.Key,
		"ANTHROPIC_ADMIN_KEY":       testanthropic.Key,
	}

	// Config replaces implicit env vars: openrouter is not in config.json.
	r := runCLI(t, []string{"audit", "openrouter"}, env, app.Options{})
	if r.code != 1 || !strings.Contains(r.errOut, "no target or provider") {
		t.Errorf("expected config to replace implicit env vars, got %+v", r)
	}

	// No fallback to ANTHROPIC_ADMIN_KEY when ANTHROPIC_ADMIN_KEY_CUSTOM is unset.
	r = runCLI(t, []string{"audit", "anthropic-only"}, env, app.Options{})
	if r.code != 1 || !strings.Contains(r.errOut, "ANTHROPIC_ADMIN_KEY_CUSTOM is not set") {
		t.Errorf("expected missing custom var without fallback, got %+v", r)
	}

	// Literal secret in config is rejected without echoing the secret.
	badCfg := writeTempConfig(t, t.TempDir(), "bad.json", `{
  "targets": [
    {
      "name": "bad-target",
      "provider": "anthropic",
      "credentials": { "admin": "sk-ant-admin01-EXAMPLE-SECRET" }
    }
  ]
}`)
	r = runCLI(t, []string{"audit", "--config", badCfg}, env, app.Options{})
	if r.code != 1 || strings.Contains(r.errOut, "SECRET") || strings.Contains(r.out, "SECRET") {
		t.Errorf("expected literal secret rejection without echo, got %+v", r)
	}
}

func TestExpectOrgIDMismatchAndIndependentFailure(t *testing.T) {
	antSrv := testanthropic.New(t)
	antSrv.OrgID = "org_EXAMPLE_ACTUAL"
	antSrv.Keys = []map[string]any{exampleKey("key_EXAMPLE_1", "k1", "active", nil)}

	orSrv := testrouter.New(t)
	orSrv.Workspaces = []string{"ws-a"}
	orSrv.Keys["ws-a"] = []string{"or-key-1"}

	cfgPath := writeTempConfig(t, t.TempDir(), "config.json", `{
  "targets": [
    {
      "name": "anthropic-mismatch",
      "provider": "anthropic",
      "expect_org_id": "org_EXAMPLE_EXPECTED",
      "credentials": { "admin": "env://ANTHROPIC_KEY_1" }
    },
    {
      "name": "openrouter-ok",
      "provider": "openrouter",
      "credentials": { "management": "env://OPENROUTER_KEY_1" }
    }
  ]
}`)
	stateHome := t.TempDir()
	env := map[string]string{
		"ANTHROPIC_KEY_1":  testanthropic.Key,
		"OPENROUTER_KEY_1": testrouter.Key,
		"XDG_STATE_HOME":   stateHome,
	}
	opts := app.Options{
		Now:        func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
		OpenRouter: openrouter.Options{BaseURL: orSrv.URL},
		Anthropic:  anthropic.Options{BaseURL: antSrv.URL, Sleep: func(context.Context, time.Duration) error { return nil }},
	}

	// Multi-target run: target 1 fails org check before listing keys; target 2 still succeeds.
	r := runCLI(t, []string{"audit", "--config", cfgPath, "--json"}, env, opts)
	if r.code != 1 {
		t.Fatalf("expected exit 1 on partial target failure, got %d", r.code)
	}
	for _, req := range antSrv.Requests() {
		if strings.Contains(req, "/api_keys") {
			t.Errorf("unexpected /api_keys call after org mismatch: %s", req)
		}
	}
	var multi model.MultiReport
	if err := json.Unmarshal([]byte(r.out), &multi); err != nil {
		t.Fatalf("decode multi: %v\n%s", err, r.out)
	}
	if len(multi.Targets) != 2 {
		t.Fatalf("got %d targets, want 2", len(multi.Targets))
	}
	if !strings.Contains(multi.Targets[0].Error, "expected \"org_EXAMPLE_EXPECTED\"") {
		t.Errorf("target 0 error: %+v", multi.Targets[0])
	}
	if multi.Targets[1].Error != "" || multi.Targets[1].Report == nil || len(multi.Targets[1].Report.Keys) != 1 {
		t.Errorf("target 1 should succeed independently: %+v", multi.Targets[1])
	}

	// Text mode also shows the coverage gap error and the succeeding target.
	txt := runCLI(t, []string{"audit", "--config", cfgPath}, env, opts)
	if txt.code != 1 {
		t.Fatalf("expected exit 1 in text mode, got %d", txt.code)
	}
	for _, want := range []string{
		"=== anthropic-mismatch (anthropic) ===",
		"ERROR (coverage gap):",
		"=== openrouter-ok (openrouter) ===",
		"OpenRouter key audit [openrouter-ok]:",
		"Targets: 1 succeeded, 1 failed",
	} {
		if !strings.Contains(txt.out, want) {
			t.Errorf("text output missing %q:\n%s", want, txt.out)
		}
	}

	// OpenRouter with expect_org_id fails cleanly since OpenRouter does not report org_id.
	orCfg := writeTempConfig(t, t.TempDir(), "or.json", `{
  "targets": [
    {
      "name": "openrouter-expect",
      "provider": "openrouter",
      "expect_org_id": "org_EXAMPLE",
      "credentials": { "management": "env://OPENROUTER_KEY_1" }
    }
  ]
}`)
	orRes := runCLI(t, []string{"audit", "openrouter-expect", "--config", orCfg}, env, opts)
	if orRes.code != 1 || !strings.Contains(orRes.errOut, "does not report an organization ID") {
		t.Errorf("expected openrouter expect_org_id error, got %+v", orRes)
	}
}

func TestMultiTargetOpenAI(t *testing.T) {
	s := testopenai.New(t)
	opts := app.Options{OpenAI: openai.Options{BaseURL: s.URL}}
	env := map[string]string{
		"OPENAI_ADMIN_KEY": testopenai.Key, "XDG_STATE_HOME": t.TempDir(), "XDG_CONFIG_HOME": t.TempDir(),
	}
	all := runCLI(t, []string{"audit"}, env, opts)
	if all.code != 0 || !strings.Contains(all.out, "=== openai (openai), org org-EXAMPLE ===") {
		t.Errorf("implicit target: %+v", all)
	}

	cfg := writeTempConfig(t, t.TempDir(), "config.json", `{"targets": [{
  "name": "openai-prod", "provider": "openai", "expect_org_id": "org-OTHER",
  "credentials": { "admin": "env://OPENAI_ADMIN_KEY" }
}]}`)
	before := len(s.Requests())
	r := runCLI(t, []string{"audit", "openai-prod", "--config", cfg}, env, opts)
	if r.code != 1 || !strings.Contains(r.errOut, `expected "org-OTHER"`) {
		t.Errorf("organization mismatch: %+v", r)
	}
	if got := s.Requests()[before:]; len(got) != 1 {
		t.Errorf("listed an unexpected organization: %v", got)
	}
}
