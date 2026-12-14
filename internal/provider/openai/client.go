// Package openai is a read-only client for OpenAI's organization Admin API.
package openai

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
	DefaultBaseURL = "https://api.openai.com"
	// AdminKeyPrefix starts every Admin API key.
	AdminKeyPrefix = "sk-admin-"

	pageSize = "100"
	maxPages = 10_000
)

// Options configures a Client. Zero values select production defaults.
type Options = provider.Options

// Client issues GET requests with an Admin key.
type Client struct{ http *provider.Client }

// New returns a client. It rejects anything but an Admin key before any request
// is made, without echoing it.
func New(key secrets.Secret, o Options) (*Client, error) {
	if !strings.HasPrefix(key.Reveal(), AdminKeyPrefix) {
		return nil, errors.New("openai: the credential is not an Admin API key (" + AdminKeyPrefix + "...)")
	}
	return &Client{http: provider.NewClient("openai", DefaultBaseURL, key, func(h http.Header, s secrets.Secret) {
		h.Set("Authorization", "Bearer "+s.Reveal())
	}, o)}, nil
}

// Organization returns the organization the key belongs to. Its ID comes from
// the body: the openai-organization response header carries the name instead.
func (c *Client) Organization(ctx context.Context) (Organization, error) {
	var o Organization
	if err := c.http.Get(ctx, "/v1/organization", nil, &o); err != nil {
		return o, err
	}
	o.ID, o.Name = provider.Clean(o.ID), provider.Clean(o.Name)
	if o.ID == "" {
		return o, errors.New("openai: organization has no identifier")
	}
	return o, nil
}

// Projects lists every project, archived ones included.
func (c *Client) Projects(ctx context.Context) ([]Project, error) {
	all, err := list(ctx, c, "/v1/organization/projects", url.Values{"include_archived": {"true"}},
		func(p Project) string { return p.ID })
	for i := range all {
		p := &all[i]
		p.ID, p.Name, p.Status = provider.Clean(p.ID), provider.Clean(p.Name), provider.Clean(p.Status)
	}
	return all, err
}

// ProjectKeys lists a project's keys, including inactive and deleted ones and
// those whose owners lost access to the project.
func (c *Client) ProjectKeys(ctx context.Context, projectID string) ([]ProjectKey, error) {
	all, err := list(ctx, c, "/v1/organization/projects/"+url.PathEscape(projectID)+"/api_keys",
		url.Values{"status": {"all"}, "owner_project_access": {"any"}},
		func(k ProjectKey) string { return k.ID })
	for i := range all {
		k := &all[i]
		k.ID, k.Name = provider.Clean(k.ID), provider.Clean(k.Name)
		k.RedactedValue, k.Status = provider.Clean(k.RedactedValue), provider.Clean(k.Status)
		if o := k.Owner; o != nil {
			o.Type = provider.Clean(o.Type)
			for _, p := range []*Principal{o.User, o.ServiceAccount} {
				if p != nil {
					p.ID, p.Name, p.Email = provider.Clean(p.ID), provider.Clean(p.Name), provider.Clean(p.Email)
				}
			}
		}
	}
	return all, err
}

// AdminKeys lists the Admin API key endpoint's entries, project keys included.
func (c *Client) AdminKeys(ctx context.Context) ([]AdminKey, error) {
	all, err := list(ctx, c, "/v1/organization/admin_api_keys", url.Values{},
		func(k AdminKey) string { return k.ID })
	for i := range all {
		k := &all[i]
		k.ID, k.Name, k.RedactedValue = provider.Clean(k.ID), provider.Clean(k.Name), provider.Clean(k.RedactedValue)
		if o := k.Owner; o != nil {
			o.Type, o.ID, o.Name = provider.Clean(o.Type), provider.Clean(o.ID), provider.Clean(o.Name)
		}
	}
	return all, err
}

// Users lists the organization's members.
func (c *Client) Users(ctx context.Context) ([]User, error) {
	all, err := list(ctx, c, "/v1/organization/users", url.Values{}, func(u User) string { return u.ID })
	for i := range all {
		u := &all[i]
		u.ID, u.Name, u.Email, u.Role = provider.Clean(u.ID), provider.Clean(u.Name), provider.Clean(u.Email), provider.Clean(u.Role)
	}
	return all, err
}

// ServiceAccounts lists a project's service accounts. OpenAI refuses this for
// an archived project.
func (c *Client) ServiceAccounts(ctx context.Context, projectID string) ([]ServiceAccount, error) {
	all, err := list(ctx, c, "/v1/organization/projects/"+url.PathEscape(projectID)+"/service_accounts", url.Values{},
		func(a ServiceAccount) string { return a.ID })
	for i := range all {
		a := &all[i]
		a.ID, a.Name, a.Role = provider.Clean(a.ID), provider.Clean(a.Name), provider.Clean(a.Role)
	}
	return all, err
}

// list reads every page. A listing that cannot be shown to be whole is an error.
func list[T any](ctx context.Context, c *Client, path string, q url.Values, id func(T) string) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	q.Set("limit", pageSize)
	for range maxPages {
		var page struct {
			Data    *[]T   `json:"data"`
			HasMore *bool  `json:"has_more"`
			LastID  string `json:"last_id"`
		}
		if err := c.http.Get(ctx, path, q, &page); err != nil {
			return nil, err
		}
		if page.Data == nil || page.HasMore == nil {
			return nil, fmt.Errorf("openai: GET %s: response has no data or has_more field", path)
		}
		for _, item := range *page.Data {
			if id(item) == "" || seen[id(item)] {
				return nil, fmt.Errorf("openai: GET %s: listed item has a missing or repeated identifier; run again", path)
			}
			seen[id(item)] = true
			all = append(all, item)
		}
		if !*page.HasMore {
			return all, nil
		}
		if len(*page.Data) == 0 || page.LastID == "" || page.LastID == q.Get("after") {
			return nil, fmt.Errorf("openai: GET %s: pagination cursor did not advance", path)
		}
		q.Set("after", page.LastID)
	}
	return nil, fmt.Errorf("openai: GET %s: too many pages", path)
}
