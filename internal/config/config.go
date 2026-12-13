// Package config defines audit targets. Without a config file, a target is
// created for each provider whose credential variable is set.
package config

import (
	"fmt"

	"github.com/mdfranz/provaud/internal/secrets"
)

// OpenRouterKeyVar holds the OpenRouter management key.
const OpenRouterKeyVar = "OPENROUTER_MANAGEMENT_KEY"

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
