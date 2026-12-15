package openai

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/secrets"
)

// maxCaseIDLen is the documented limit on a safety case ID.
const maxCaseIDLen = 128

// SafetyClient reads safety enforcement cases. It needs a restricted key with
// Safety: Read (api.safety.read); Admin keys lack that scope.
type SafetyClient struct{ http *provider.Client }

// NewSafety returns a safety client. It rejects an Admin key before any
// request is made, since OpenAI refuses it with a 403.
func NewSafety(key secrets.Secret, o Options) (*SafetyClient, error) {
	if strings.HasPrefix(key.Reveal(), AdminKeyPrefix) {
		return nil, errors.New("openai: an Admin API key cannot read safety cases; use a restricted key with Safety: Read")
	}
	return &SafetyClient{http: provider.NewClient("openai", DefaultBaseURL, key, func(h http.Header, s secrets.Secret) {
		h.Set("Authorization", "Bearer "+s.Reveal())
	}, o)}, nil
}

// ValidCaseID reports whether id can name a safety case.
func ValidCaseID(id string) bool {
	if id == "" || len(id) > maxCaseIDLen {
		return false
	}
	for _, r := range id {
		if r <= ' ' || r == '/' || r > '~' {
			return false
		}
	}
	return true
}

// SafetyCase fetches one case. A 404 means the key's organization does not
// own it, or that it does not exist; OpenAI does not say which.
func (c *SafetyClient) SafetyCase(ctx context.Context, id string) (SafetyCase, error) {
	if !ValidCaseID(id) {
		return SafetyCase{}, errors.New("openai: invalid safety case ID")
	}
	var sc SafetyCase
	if err := c.http.Get(ctx, "/v1/safety/cases/"+url.PathEscape(id), nil, &sc); err != nil {
		return sc, err
	}
	sc.ID, sc.Object, sc.EntityIdentifier = provider.Clean(sc.ID), provider.Clean(sc.Object), provider.Clean(sc.EntityIdentifier)
	if sc.Notice != nil {
		sc.Notice.Type = provider.Clean(sc.Notice.Type)
	}
	if sc.Reason != nil {
		r := provider.Clean(*sc.Reason)
		sc.Reason = &r
	}
	if sc.ID == "" {
		return sc, errors.New("openai: safety case has no identifier")
	}
	return sc, nil
}
