package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfigFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadValidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeConfigFile(t, path, `{
  "targets": [
    {
      "name": "anthropic-prod",
      "provider": "anthropic",
      "expect_org_id": "org_EXAMPLE_PROD",
      "credentials": { "admin": "env://ANTHROPIC_ADMIN_KEY_PROD" },
      "settings": { "region": "example-region" }
    },
    {
      "name": "anthropic-research",
      "provider": "anthropic",
      "credentials": { "admin": "env://ANTHROPIC_ADMIN_KEY_RESEARCH" }
    }
  ]
}`)
	targets, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(targets) != 2 {
		t.Fatalf("got %d targets, want 2", len(targets))
	}
	if targets[0].Name != "anthropic-prod" || targets[0].ExpectOrgID != "org_EXAMPLE_PROD" || len(targets[0].Settings) == 0 {
		t.Errorf("target[0]: %+v", targets[0])
	}
	if targets[1].Name != "anthropic-research" || targets[1].ExpectOrgID != "" {
		t.Errorf("target[1]: %+v", targets[1])
	}
}

func TestLoadRejectsInvalidConfigs(t *testing.T) {
	cases := map[string]string{
		"literal secret":     `{"targets":[{"name":"a","provider":"anthropic","credentials":{"admin":"sk-ant-EXAMPLE-secret"}}]}`,
		"disguised secret":   `{"targets":[{"name":"a","provider":"anthropic","credentials":{"admin":"env://sk-ant-EXAMPLE-secret"}}]}`,
		"unsupported scheme": `{"targets":[{"name":"a","provider":"anthropic","credentials":{"admin":"gcp-sm://projects/p/secrets/s/versions/latest"}}]}`,
		"aws scheme":         `{"targets":[{"name":"a","provider":"anthropic","credentials":{"admin":"aws-sm://arn:aws:secretsmanager:region:account:secret:name"}}]}`,
		"unknown field":      `{"targets":[{"name":"a","provider":"anthropic","credentials":{"admin":"env://K"},"extra":1}]}`,
		"empty targets":      `{"targets":[]}`,
		"duplicate names":    `{"targets":[{"name":"a","provider":"anthropic","credentials":{"admin":"env://K1"}},{"name":"a","provider":"openrouter","credentials":{"management":"env://K2"}}]}`,
		"unsafe target name": `{"targets":[{"name":"../bad","provider":"anthropic","credentials":{"admin":"env://K"}}]}`,
		"unsafe provider":    `{"targets":[{"name":"a","provider":"bad/provider","credentials":{"admin":"env://K"}}]}`,
		"empty role":         `{"targets":[{"name":"a","provider":"anthropic","credentials":{" ":"env://K"}}]}`,
		"trailing json":      `{"targets":[{"name":"a","provider":"anthropic","credentials":{"admin":"env://K"}}]} {}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			writeConfigFile(t, path, body)
			_, err := Load(path)
			if err == nil {
				t.Fatalf("expected error for %s", name)
			}
			if strings.Contains(err.Error(), "EXAMPLE") {
				t.Fatalf("error echoed literal secret: %v", err)
			}
		})
	}
}

func TestLoadOrImplicitAndSelect(t *testing.T) {
	xdg := t.TempDir()
	env := map[string]string{
		"XDG_CONFIG_HOME":           xdg,
		"ANTHROPIC_ADMIN_KEY":       "sk-ant-admin01-EXAMPLE",
		"OPENROUTER_MANAGEMENT_KEY": "sk-or-EXAMPLE",
	}
	getenv := func(k string) string { return env[k] }

	// No config file -> implicit targets.
	targets, fromCfg, err := LoadOrImplicit("", getenv)
	if err != nil || fromCfg || len(targets) != 2 {
		t.Fatalf("implicit: targets=%v fromCfg=%v err=%v", targets, fromCfg, err)
	}
	if _, err := Select(targets, fromCfg, "doubleword"); !errors.Is(err, ErrUnknownTarget) {
		t.Errorf("expected ErrUnknownTarget, got %v", err)
	}

	// Explicit missing --config does not fall back to implicit env vars.
	if _, _, err := LoadOrImplicit(filepath.Join(xdg, "missing.json"), getenv); err == nil {
		t.Fatal("expected error for missing explicit --config")
	}

	// Default $XDG_CONFIG_HOME/provaud/config.json replaces implicit targets.
	defaultCfg := filepath.Join(xdg, "provaud", "config.json")
	writeConfigFile(t, defaultCfg, `{
  "targets": [
    {"name": "anthropic-one", "provider": "anthropic", "credentials": {"admin": "env://K1"}},
    {"name": "anthropic-two", "provider": "anthropic", "credentials": {"admin": "env://K2"}}
  ]
}`)
	targets, fromCfg, err = LoadOrImplicit("", getenv)
	if err != nil || !fromCfg || len(targets) != 2 {
		t.Fatalf("default config: targets=%v fromCfg=%v err=%v", targets, fromCfg, err)
	}
	if _, err := Select(targets, fromCfg, "openrouter"); !errors.Is(err, ErrUnknownTarget) {
		t.Errorf("expected openrouter to be unavailable when config replaces implicit targets, got %v", err)
	}
	byName, err := Select(targets, fromCfg, "anthropic-two")
	if err != nil || len(byName) != 1 || byName[0].Name != "anthropic-two" {
		t.Errorf("Select by name: %v, %v", byName, err)
	}
	byProvider, err := Select(targets, fromCfg, "anthropic")
	if err != nil || len(byProvider) != 2 {
		t.Errorf("Select by provider: %v, %v", byProvider, err)
	}
}

func TestNoFallbackToDefaultEnvVar(t *testing.T) {
	target := Target{
		Name:        "anthropic-prod",
		Provider:    "anthropic",
		Credentials: map[string]string{"admin": "env://ANTHROPIC_ADMIN_KEY_PROD"},
	}
	getenv := func(k string) string {
		if k == AnthropicKeyVar {
			return "sk-ant-admin01-DEFAULT-SHOULD-NOT-BE-USED"
		}
		return ""
	}
	if _, err := target.Credential("admin", getenv); err == nil || !strings.Contains(err.Error(), "ANTHROPIC_ADMIN_KEY_PROD") {
		t.Fatalf("expected missing ANTHROPIC_ADMIN_KEY_PROD error without fallback, got %v", err)
	}
}
