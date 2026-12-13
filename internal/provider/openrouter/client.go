// Package openrouter is a read-only client for OpenRouter's management API.
package openrouter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/secrets"
)

// DefaultBaseURL is the production API.
const DefaultBaseURL = "https://openrouter.ai/api/v1"

// errShifted means offset pagination could not be trusted.
var errShifted = errors.New("openrouter: list changed or did not page consistently during listing; run again")

const maxPages = 10_000

// APIError is a non-2xx response.
type APIError = provider.APIError

// Options configures a Client. Zero values select production defaults.
type Options = provider.Options

// Client issues GET requests with a management key.
type Client struct{ http *provider.Client }

// New returns a client.
func New(key secrets.Secret, o Options) *Client {
	return &Client{provider.NewClient("openrouter", DefaultBaseURL, key, func(h http.Header, s secrets.Secret) {
		h.Set("Authorization", "Bearer "+s.Reveal())
	}, o)}
}

// Workspaces lists every workspace. A workspace-scoped key gets a 403 APIError.
func (c *Client) Workspaces(ctx context.Context) ([]Workspace, error) {
	total := -1
	all, err := paginate(func(offset int) ([]Workspace, error) {
		var page struct {
			Data       *[]Workspace `json:"data"`
			TotalCount int          `json:"total_count"`
		}
		q := url.Values{"offset": {strconv.Itoa(offset)}, "limit": {"100"}}
		if err := c.http.Get(ctx, "/workspaces", q, &page); err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) {
				apiErr.AfterFirstPage = total >= 0
			}
			return nil, err
		}
		if page.Data == nil {
			return nil, errors.New("openrouter: /workspaces response has no data field")
		}
		// A count that moves means the list changed under the offsets, which
		// can skip a workspace.
		if total >= 0 && page.TotalCount != total {
			return nil, fmt.Errorf("openrouter: workspace count changed from %d to %d during listing; run again", total, page.TotalCount)
		}
		total = page.TotalCount
		return *page.Data, nil
	}, func(w Workspace) string { return w.ID })
	if err != nil {
		return nil, err
	}
	if len(all) < total {
		return nil, fmt.Errorf("openrouter: got %d of %d workspaces", len(all), total)
	}
	for i := range all {
		w := &all[i]
		w.ID, w.Name, w.Slug = clean(w.ID), clean(w.Name), clean(w.Slug)
	}
	return all, nil
}

// Keys lists keys, including disabled and expired ones. An empty workspaceID
// means the credential's default workspace.
func (c *Client) Keys(ctx context.Context, workspaceID string) ([]Key, error) {
	all, err := paginate(func(offset int) ([]Key, error) {
		var page struct {
			Data *[]Key `json:"data"`
		}
		q := url.Values{
			"offset":           {strconv.Itoa(offset)},
			"include_disabled": {"true"},
			"include_expired":  {"true"},
		}
		if workspaceID != "" {
			q.Set("workspace_id", workspaceID)
		}
		if err := c.http.Get(ctx, "/keys", q, &page); err != nil {
			return nil, err
		}
		if page.Data == nil {
			return nil, errors.New("openrouter: /keys response has no data field")
		}
		return *page.Data, nil
	}, func(k Key) string { return k.Hash })
	if err != nil {
		return nil, err
	}
	for i := range all {
		cleanKey(&all[i])
	}
	return all, nil
}

// paginate reads by offset. Each request after the first starts one item early:
// if that item is not the last one already read, the list shifted and an item
// may have been skipped, so the run fails. It ends on a page with nothing past
// that overlap, confirmed by an empty page, never merely on a short page.
func paginate[T any](fetch func(offset int) ([]T, error), id func(T) string) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	add := func(items []T) error {
		for _, item := range items {
			k := id(item)
			if k == "" {
				return errors.New("openrouter: listed item has no identifier")
			}
			if seen[k] {
				return errShifted
			}
			seen[k] = true
			all = append(all, item)
		}
		return nil
	}
	first, err := fetch(0)
	if err != nil || len(first) == 0 {
		return nil, err
	}
	if err := add(first); err != nil {
		return nil, err
	}
	for range maxPages {
		page, err := fetch(len(all) - 1)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 || id(page[0]) != id(all[len(all)-1]) {
			return nil, errShifted
		}
		if len(page) == 1 {
			rest, err := fetch(len(all))
			if err != nil {
				return nil, err
			}
			if len(rest) != 0 {
				// The list grew, or pages are too small to overlap.
				return nil, errShifted
			}
			return all, nil
		}
		if err := add(page[1:]); err != nil {
			return nil, err
		}
	}
	return nil, errors.New("openrouter: too many pages")
}

func clean(s string) string { return provider.Clean(s) }

func cleanPtr(s *string) {
	if s != nil {
		*s = clean(*s)
	}
}

func cleanKey(k *Key) {
	k.Hash, k.Name, k.Label, k.WorkspaceID = clean(k.Hash), clean(k.Name), clean(k.Label), clean(k.WorkspaceID)
	cleanPtr(k.LimitReset)
	cleanPtr(k.CreatorUserID)
	for i := range k.Tags {
		k.Tags[i].Key = clean(k.Tags[i].Key)
		cleanPtr(k.Tags[i].Value)
	}
}
