// Package config defines audit targets. Without a config file, a target is
// created for each provider whose credential variable is set.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/mdfranz/provaud/internal/secrets"
)

// Credential variables. Inference key variables are never read.
const (
	OpenRouterKeyVar = "OPENROUTER_MANAGEMENT_KEY"
	AnthropicKeyVar  = "ANTHROPIC_ADMIN_KEY"
	OpenAIKeyVar     = "OPENAI_ADMIN_KEY"
	// OpenAISafetyKeyVar holds a restricted key with Safety: Read, used only
	// to look up safety cases.
	OpenAISafetyKeyVar = "OPENAI_SAFETY_KEY"
)

// ErrUnknownTarget indicates a requested target or provider selector did not match.
var ErrUnknownTarget = errors.New("unknown target")

// StateDir resolves the directory for local audit history.
func StateDir(override string, getenv func(string) string) (string, error) {
	if override != "" {
		return override, nil
	}
	if getenv != nil {
		if dir := getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
			return filepath.Join(dir, "provaud"), nil
		}
		if home := getenv("HOME"); home != "" {
			return filepath.Join(home, ".local", "state", "provaud"), nil
		}
	}
	return "", errors.New("cannot locate the state directory: use --state-dir")
}

// DefaultConfigPath resolves the default config file path under XDG_CONFIG_HOME
// or HOME/.config. It returns "" if neither is set.
func DefaultConfigPath(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	if dir := getenv("XDG_CONFIG_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "provaud", "config.json")
	}
	if home := getenv("HOME"); home != "" {
		return filepath.Join(home, ".config", "provaud", "config.json")
	}
	return ""
}

// Target is one thing to audit.
type Target struct {
	Name        string            `json:"name"`
	Provider    string            `json:"provider"`
	ExpectOrgID string            `json:"expect_org_id,omitempty"`
	Credentials map[string]string `json:"credentials"`
	Settings    json.RawMessage   `json:"settings,omitempty"`
}

// OpenRouter returns the implicit OpenRouter target.
func OpenRouter() Target {
	return Target{
		Name:        "openrouter",
		Provider:    "openrouter",
		Credentials: map[string]string{"management": "env://" + OpenRouterKeyVar},
	}
}

// Anthropic returns the implicit Anthropic target.
func Anthropic() Target {
	return Target{
		Name:        "anthropic",
		Provider:    "anthropic",
		Credentials: map[string]string{"admin": "env://" + AnthropicKeyVar},
	}
}

// OpenAI returns the implicit OpenAI target. The safety role is resolved only
// when a safety case is looked up.
func OpenAI() Target {
	return Target{
		Name:     "openai",
		Provider: "openai",
		Credentials: map[string]string{
			"admin":  "env://" + OpenAIKeyVar,
			"safety": "env://" + OpenAISafetyKeyVar,
		},
	}
}

// Credential resolves the secret for role.
func (t Target) Credential(role string, getenv func(string) string) (secrets.Secret, error) {
	ref, ok := t.Credentials[role]
	if !ok {
		return secrets.Secret{}, fmt.Errorf("target %s has no %s credential", t.Name, role)
	}
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	s, err := secrets.Resolve(ref, getenv)
	if err != nil {
		return secrets.Secret{}, fmt.Errorf("target %s: %w", t.Name, err)
	}
	return s, nil
}

// Load reads and validates targets from a JSON config file.
func Load(path string) ([]Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg struct {
		Targets []Target `json:"targets"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("parse config %s: unexpected trailing data", path)
	}
	if len(cfg.Targets) == 0 {
		return nil, fmt.Errorf("config %s: targets must not be empty", path)
	}
	seen := make(map[string]bool, len(cfg.Targets))
	for i := range cfg.Targets {
		t := &cfg.Targets[i]
		if !isSafeSegment(t.Name) {
			return nil, fmt.Errorf("config %s: target[%d] has an invalid name %q", path, i, t.Name)
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("config %s: duplicate target name %q", path, t.Name)
		}
		seen[t.Name] = true
		if !isSafeSegment(t.Provider) {
			return nil, fmt.Errorf("config %s: target %q has an invalid provider %q", path, t.Name, t.Provider)
		}
		for role, ref := range t.Credentials {
			if strings.TrimSpace(role) == "" {
				return nil, fmt.Errorf("config %s: target %q has an empty credential role", path, t.Name)
			}
			if err := secrets.ValidateRef(ref); err != nil {
				return nil, fmt.Errorf("config %s: target %q credential %q: %w", path, t.Name, role, err)
			}
		}
	}
	return cfg.Targets, nil
}

// ImplicitTargets returns the zero-config targets whose default environment
// variables are set.
func ImplicitTargets(getenv func(string) string) []Target {
	if getenv == nil {
		return nil
	}
	var targets []Target
	if strings.TrimSpace(getenv(AnthropicKeyVar)) != "" {
		targets = append(targets, Anthropic())
	}
	if strings.TrimSpace(getenv(OpenAIKeyVar)) != "" {
		targets = append(targets, OpenAI())
	}
	if strings.TrimSpace(getenv(OpenRouterKeyVar)) != "" {
		targets = append(targets, OpenRouter())
	}
	return targets
}

// LoadOrImplicit loads explicitPath when given, otherwise checks the default
// config path if it exists, and otherwise returns ImplicitTargets.
func LoadOrImplicit(explicitPath string, getenv func(string) string) ([]Target, bool, error) {
	if explicitPath != "" {
		targets, err := Load(explicitPath)
		if err != nil {
			return nil, true, err
		}
		return targets, true, nil
	}
	if p := DefaultConfigPath(getenv); p != "" {
		targets, err := Load(p)
		if err == nil {
			return targets, true, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, err
		}
	}
	return ImplicitTargets(getenv), false, nil
}

// Select filters configured or implicit targets by selector. An empty selector
// returns all targets (failing if none are available).
func Select(targets []Target, fromConfig bool, selector string) ([]Target, error) {
	if selector == "" {
		if len(targets) == 0 {
			return nil, errors.New("no targets configured: set OPENROUTER_MANAGEMENT_KEY, ANTHROPIC_ADMIN_KEY or OPENAI_ADMIN_KEY, or pass --config")
		}
		return targets, nil
	}
	if fromConfig {
		for _, t := range targets {
			if t.Name == selector {
				return []Target{t}, nil
			}
		}
		var byProvider []Target
		for _, t := range targets {
			if t.Provider == selector {
				byProvider = append(byProvider, t)
			}
		}
		if len(byProvider) > 0 {
			return byProvider, nil
		}
		return nil, fmt.Errorf("%w: no target or provider named %q in config", ErrUnknownTarget, selector)
	}
	switch selector {
	case "openrouter":
		return []Target{OpenRouter()}, nil
	case "anthropic":
		return []Target{Anthropic()}, nil
	case "openai":
		return []Target{OpenAI()}, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknownTarget, selector)
	}
}

func isSafeSegment(s string) bool {
	if s == "" || s == "." || !filepath.IsLocal(s) || filepath.Base(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
