// Package config defines audit targets. Without a config file, a target is
// created for each provider whose credential variable is set.
package config

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/mdfranz/provaud/internal/secrets"
)

// Credential variables. Inference key variables are never read.
const (
	OpenRouterKeyVar = "OPENROUTER_MANAGEMENT_KEY"
	AnthropicKeyVar  = "ANTHROPIC_ADMIN_KEY"
	OpenAIKeyVar     = "OPENAI_ADMIN_KEY"
)

// StateDir resolves the directory for local audit history.
func StateDir(override string, getenv func(string) string) (string, error) {
	if override != "" {
		return override, nil
	}
	if dir := getenv("XDG_STATE_HOME"); filepath.IsAbs(dir) {
		return filepath.Join(dir, "provaud"), nil
	}
	if home := getenv("HOME"); home != "" {
		return filepath.Join(home, ".local", "state", "provaud"), nil
	}
	return "", errors.New("cannot locate the state directory: use --state-dir")
}

// Target is one thing to audit.
type Target struct {
	Name     string
	Provider string
	// Credentials maps a role to a secret reference.
	Credentials map[string]string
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

// OpenAI returns the implicit OpenAI target.
func OpenAI() Target {
	return Target{
		Name:        "openai",
		Provider:    "openai",
		Credentials: map[string]string{"admin": "env://" + OpenAIKeyVar},
	}
}

// Credential resolves the secret for role.
func (t Target) Credential(role string, getenv func(string) string) (secrets.Secret, error) {
	ref, ok := t.Credentials[role]
	if !ok {
		return secrets.Secret{}, fmt.Errorf("target %s has no %s credential", t.Name, role)
	}
	s, err := secrets.Resolve(ref, getenv)
	if err != nil {
		return secrets.Secret{}, fmt.Errorf("target %s: %w", t.Name, err)
	}
	return s, nil
}
