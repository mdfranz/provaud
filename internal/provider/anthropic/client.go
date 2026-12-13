// Package anthropic is a read-only client for Anthropic's Admin API.
package anthropic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/secrets"
)

const (
	// DefaultBaseURL is the production API.
	DefaultBaseURL = "https://api.anthropic.com"
	// AdminKeyPrefix starts every Console Admin API key.
	AdminKeyPrefix = "sk-ant-admin01-"

	version  = "2026-10-21"
	maxPages = 10_000
)

// APIError is a non-2xx response.
type APIError = provider.APIError

// Options configures a Client. Zero values select production defaults.
type Options = provider.Options

// Client issues GET requests with a Console Admin key.
type Client struct {
	http      *provider.Client
	analytics *provider.Client // adds the beta header
}

// New returns a client. It rejects anything but a Console Admin key before any
// request is made, without echoing it.
func New(key secrets.Secret, o Options) (*Client, error) {
	if !strings.HasPrefix(key.Reveal(), AdminKeyPrefix) {
		return nil, errors.New("anthropic: the credential is not a Console Admin API key (" + AdminKeyPrefix + "...)")
	}
	client := func(beta string) *provider.Client {
		return provider.NewClient("anthropic", DefaultBaseURL, key, func(h http.Header, s secrets.Secret) {
			h.Set("x-api-key", s.Reveal())
			h.Set("anthropic-version", version)
			if beta != "" {
				h.Set("anthropic-beta", beta)
			}
		}, o)
	}
	return &Client{http: client(""), analytics: client(analyticsBeta)}, nil
}

// Organization returns the organization the key belongs to.
func (c *Client) Organization(ctx context.Context) (Organization, error) {
	var o Organization
	if err := c.http.Get(ctx, "/v1/organizations/me", nil, &o); err != nil {
		return o, err
	}
	o.ID, o.Name = provider.Clean(o.ID), provider.Clean(o.Name)
	if o.ID == "" {
		return o, errors.New("anthropic: organization has no identifier")
	}
	return o, nil
}

// ComplianceState returns the Compliance API state, such as "enabled".
func (c *Client) ComplianceState(ctx context.Context) (string, error) {
	var s struct {
		State struct {
			Type string `json:"type"`
		} `json:"state"`
	}
	if err := c.http.Get(ctx, "/v1/organizations/compliance_settings", nil, &s); err != nil {
		return "", err
	}
	if s.State.Type == "" {
		return "", errors.New("anthropic: compliance settings have no state")
	}
	return provider.Clean(s.State.Type), nil
}

// APIKeys lists every API key. workspace_id is never sent: any value would
// hide organization-scoped keys.
func (c *Client) APIKeys(ctx context.Context) ([]Key, error) {
	var all []Key
	seen := map[string]bool{}
	q := url.Values{"limit": {"1000"}}
	for range maxPages {
		var page struct {
			Data    *[]Key `json:"data"`
			HasMore *bool  `json:"has_more"`
			LastID  string `json:"last_id"`
		}
		if err := c.http.Get(ctx, "/v1/organizations/api_keys", q, &page); err != nil {
			return nil, err
		}
		if page.Data == nil {
			return nil, errors.New("anthropic: api_keys response has no data field")
		}
		// Reading an absent value as false would pass off a truncated list
		// as the whole inventory.
		if page.HasMore == nil {
			return nil, errors.New("anthropic: api_keys response has no has_more field")
		}
		for _, k := range *page.Data {
			if k.ID == "" || seen[k.ID] {
				return nil, errors.New("anthropic: listed key has a missing or repeated identifier; run again")
			}
			seen[k.ID] = true
			all = append(all, k)
		}
		if !*page.HasMore {
			for i := range all {
				cleanKey(&all[i])
			}
			return all, nil
		}
		// An unusable cursor would end the listing early or loop.
		if len(*page.Data) == 0 || page.LastID == "" || page.LastID == q.Get("after_id") {
			return nil, fmt.Errorf("anthropic: pagination cursor did not advance after %d keys", len(all))
		}
		q.Set("after_id", page.LastID)
	}
	return nil, errors.New("anthropic: too many pages")
}

func cleanKey(k *Key) {
	k.ID, k.Name, k.Status = provider.Clean(k.ID), provider.Clean(k.Name), provider.Clean(k.Status)
	k.PartialKeyHint = provider.Clean(k.PartialKeyHint)
	k.Scope.Type, k.Scope.WorkspaceID = provider.Clean(k.Scope.Type), provider.Clean(k.Scope.WorkspaceID)
	for _, a := range []*Actor{k.CreatedBy, k.Principal} {
		if a != nil {
			a.Type, a.ID = provider.Clean(a.Type), provider.Clean(a.ID)
			a.UserID, a.ServiceAccountID = provider.Clean(a.UserID), provider.Clean(a.ServiceAccountID)
		}
	}
}
