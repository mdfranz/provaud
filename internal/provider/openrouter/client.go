// Package openrouter is a read-only client for OpenRouter's management API.
package openrouter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mdfranz/provaud/internal/sanitize"
	"github.com/mdfranz/provaud/internal/secrets"
)

// DefaultBaseURL is the production API.
const DefaultBaseURL = "https://openrouter.ai/api/v1"

// errShifted means offset pagination could not be trusted.
var errShifted = errors.New("openrouter: list changed or did not page consistently during listing; run again")

const (
	maxAttempts  = 4
	maxBodyBytes = 16 << 20
	maxPages     = 10_000
	maxWait      = 30 * time.Second
)

// APIError is a non-2xx response.
type APIError struct {
	Status  int
	Path    string
	Message string
	// AfterFirstPage reports a workspace listing failure after it began.
	AfterFirstPage bool
}

func (e *APIError) Error() string {
	return fmt.Sprintf("openrouter: GET %s: %d %s", e.Path, e.Status, e.Message)
}

// Options configures a Client. Zero values select production defaults.
type Options struct {
	BaseURL   string
	Transport http.RoundTripper
	Timeout   time.Duration // per attempt
	Sleep     func(context.Context, time.Duration) error
}

// Client issues GET requests with a management key.
type Client struct {
	base  string
	key   secrets.Secret
	http  *http.Client
	sleep func(context.Context, time.Duration) error
}

// New returns a client.
func New(key secrets.Secret, o Options) *Client {
	if o.BaseURL == "" {
		o.BaseURL = DefaultBaseURL
	}
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	if o.Sleep == nil {
		o.Sleep = sleep
	}
	return &Client{
		base:  strings.TrimRight(o.BaseURL, "/"),
		key:   key,
		sleep: o.Sleep,
		http: &http.Client{
			Transport: o.Transport,
			Timeout:   o.Timeout,
			// The API does not redirect; never carry the key elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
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
		if err := c.get(ctx, "/workspaces", q, &page); err != nil {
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
		if err := c.get(ctx, "/keys", q, &page); err != nil {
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

func clean(s string) string { return sanitize.Text(s, sanitize.MaxLen) }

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

// get fetches path into out, retrying rate limits, server errors and
// transport failures.
func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	var last error
	for attempt := range maxAttempts {
		retryAfter, retry, err := c.once(ctx, path, q, out)
		if err == nil {
			return nil
		}
		last = err
		if !retry || ctx.Err() != nil || attempt == maxAttempts-1 {
			break
		}
		wait := max(retryAfter, time.Second<<attempt)
		if err := c.sleep(ctx, min(wait, maxWait)); err != nil {
			return err
		}
	}
	return last
}

func (c *Client) once(ctx context.Context, path string, q url.Values, out any) (retryAfter time.Duration, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return 0, false, fmt.Errorf("openrouter: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.key.Reveal())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "provaud")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, true, fmt.Errorf("openrouter: GET %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }() // read-only; nothing to do on failure
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return 0, true, fmt.Errorf("openrouter: GET %s: reading response: %w", path, err)
	}
	if len(body) > maxBodyBytes {
		return 0, false, fmt.Errorf("openrouter: GET %s: response too large", path)
	}
	if resp.StatusCode != http.StatusOK {
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			retryAfter = time.Duration(min(s, int(maxWait/time.Second))) * time.Second
		}
		retry = resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return retryAfter, retry, &APIError{Status: resp.StatusCode, Path: path, Message: c.errorMessage(body, resp.StatusCode)}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return 0, false, fmt.Errorf("openrouter: GET %s: decoding response: %w", path, err)
	}
	return 0, false, nil
}

// errorMessage takes only the documented error.message, never the raw body.
func (c *Client) errorMessage(body []byte, status int) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || e.Error.Message == "" {
		return http.StatusText(status)
	}
	return clean(strings.ReplaceAll(e.Error.Message, c.key.Reveal(), "[redacted]"))
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
