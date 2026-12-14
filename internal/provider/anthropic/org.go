package anthropic

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider"
)

var (
	_ provider.ContainerLister    = (*Client)(nil)
	_ provider.PrincipalLister    = (*Client)(nil)
	_ provider.SpendControlLister = (*Client)(nil)
)

// listByID paginates Anthropic after_id-based list endpoints.
func listByID[T any](ctx context.Context, c *Client, path, resource string, baseQuery url.Values, idFn func(T) string, cleanFn func(*T)) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	q := url.Values{"limit": {"1000"}}
	for k, vals := range baseQuery {
		q[k] = append([]string(nil), vals...)
	}
	for range maxPages {
		var page struct {
			Data    *[]T   `json:"data"`
			HasMore *bool  `json:"has_more"`
			LastID  string `json:"last_id"`
		}
		if err := c.http.Get(ctx, path, q, &page); err != nil {
			return nil, err
		}
		if page.Data == nil {
			return nil, fmt.Errorf("anthropic: %s response has no data field", resource)
		}
		if page.HasMore == nil {
			return nil, fmt.Errorf("anthropic: %s response has no has_more field", resource)
		}
		for _, item := range *page.Data {
			id := provider.Clean(idFn(item))
			if id == "" || seen[id] {
				return nil, fmt.Errorf("anthropic: listed %s has a missing or repeated identifier; run again", resource)
			}
			seen[id] = true
			all = append(all, item)
		}
		if !*page.HasMore {
			for i := range all {
				cleanFn(&all[i])
			}
			return all, nil
		}
		if len(*page.Data) == 0 || page.LastID == "" || page.LastID == q.Get("after_id") {
			return nil, fmt.Errorf("anthropic: %s pagination cursor did not advance after %d items", resource, len(all))
		}
		q.Set("after_id", page.LastID)
	}
	return nil, fmt.Errorf("anthropic: %s returned too many pages", resource)
}

// Workspaces lists organization workspaces. Pass includeDefault to include the
// default workspace.
func (c *Client) Workspaces(ctx context.Context, includeDefault bool) ([]Workspace, error) {
	var q url.Values
	if includeDefault {
		q = url.Values{"include_default": {"true"}}
	}
	return listByID(ctx, c, "/v1/organizations/workspaces", "workspaces", q,
		func(w Workspace) string { return w.ID },
		func(w *Workspace) {
			w.ID = provider.Clean(w.ID)
			w.Type = provider.Clean(w.Type)
			w.Name = provider.Clean(w.Name)
		},
	)
}

// ListContainers implements provider.ContainerLister. Anthropic's API does not
// include an is_default boolean on workspaces, so non-default workspaces are
// diffed against include_default=true to identify the default workspace.
func (c *Client) ListContainers(ctx context.Context, meta provider.TargetMeta) ([]model.Container, error) {
	withoutDefault, err := c.Workspaces(ctx, false)
	if err != nil {
		return nil, err
	}
	nonDefault := make(map[string]bool, len(withoutDefault))
	for _, w := range withoutDefault {
		nonDefault[w.ID] = true
	}
	withDefault, err := c.Workspaces(ctx, true)
	if err != nil {
		return nil, err
	}
	out := make([]model.Container, 0, len(withDefault))
	for _, w := range withDefault {
		out = append(out, model.Container{
			Target:     meta.Target,
			Provider:   meta.Provider,
			OrgID:      meta.OrgID,
			ID:         w.ID,
			Name:       w.Name,
			IsDefault:  !nonDefault[w.ID],
			CreatedAt:  w.CreatedAt,
			ArchivedAt: w.ArchivedAt,
		})
	}
	return out, nil
}

// Users lists organization users.
func (c *Client) Users(ctx context.Context) ([]User, error) {
	return listByID(ctx, c, "/v1/organizations/users", "users", nil,
		func(u User) string { return u.ID },
		func(u *User) {
			u.ID = provider.Clean(u.ID)
			u.Type = provider.Clean(u.Type)
			u.Email = provider.Clean(u.Email)
			u.Name = provider.Clean(u.Name)
			u.Role = provider.Clean(u.Role)
		},
	)
}

// ListPrincipals implements provider.PrincipalLister.
func (c *Client) ListPrincipals(ctx context.Context, meta provider.TargetMeta) ([]model.Principal, error) {
	users, err := c.Users(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.Principal, 0, len(users))
	for _, u := range users {
		out = append(out, model.Principal{
			Target:   meta.Target,
			Provider: meta.Provider,
			OrgID:    meta.OrgID,
			ID:       u.ID,
			Type:     "user",
			Email:    u.Email,
			Name:     u.Name,
			Role:     u.Role,
			Status:   "active",
			AddedAt:  u.AddedAt,
		})
	}
	return out, nil
}

// Invites lists organization invitations.
func (c *Client) Invites(ctx context.Context) ([]Invite, error) {
	return listByID(ctx, c, "/v1/organizations/invites", "invites", nil,
		func(inv Invite) string { return inv.ID },
		func(inv *Invite) {
			inv.ID = provider.Clean(inv.ID)
			inv.Type = provider.Clean(inv.Type)
			inv.Email = provider.Clean(inv.Email)
			inv.Role = provider.Clean(inv.Role)
			inv.Status = provider.Clean(inv.Status)
		},
	)
}

// ListInvites implements provider.PrincipalLister.
func (c *Client) ListInvites(ctx context.Context, meta provider.TargetMeta) ([]model.Invite, error) {
	invites, err := c.Invites(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.Invite, 0, len(invites))
	for _, inv := range invites {
		out = append(out, model.Invite{
			Target:     meta.Target,
			Provider:   meta.Provider,
			OrgID:      meta.OrgID,
			ID:         inv.ID,
			Email:      inv.Email,
			Role:       inv.Role,
			Status:     inv.Status,
			CreatedAt:  inv.InvitedAt,
			ExpiresAt:  inv.ExpiresAt,
			AcceptedAt: inv.AcceptedAt,
		})
	}
	return out, nil
}

// listRateLimits paginates Anthropic next_page/page= rate-limit endpoints.
func (c *Client) listRateLimits(ctx context.Context, path string, baseQuery url.Values) ([]RateLimit, error) {
	var all []RateLimit
	q := url.Values{}
	for k, vals := range baseQuery {
		q[k] = append([]string(nil), vals...)
	}
	seenPages := map[string]bool{}
	for range maxPages {
		var page struct {
			Data     *[]RateLimit `json:"data"`
			NextPage *string      `json:"next_page"`
		}
		if err := c.http.Get(ctx, path, q, &page); err != nil {
			return nil, err
		}
		if page.Data == nil {
			return nil, errors.New("anthropic: rate_limits response has no data field")
		}
		all = append(all, *page.Data...)
		if page.NextPage == nil || *page.NextPage == "" {
			for i := range all {
				cleanRateLimit(&all[i])
			}
			return all, nil
		}
		if seenPages[*page.NextPage] {
			return nil, errors.New("anthropic: rate_limits pagination cursor repeated")
		}
		seenPages[*page.NextPage] = true
		q.Set("page", *page.NextPage)
	}
	return nil, errors.New("anthropic: rate_limits returned too many pages")
}

func cleanRateLimit(rl *RateLimit) {
	rl.ID = provider.Clean(rl.ID)
	rl.RateLimitID = provider.Clean(rl.RateLimitID)
	rl.WorkspaceID = provider.Clean(rl.WorkspaceID)
	rl.Type = provider.Clean(rl.Type)
	rl.GroupType = provider.Clean(rl.GroupType)
	for i := range rl.Models {
		rl.Models[i] = provider.Clean(rl.Models[i])
	}
	for i := range rl.Limits {
		rl.Limits[i].Type = provider.Clean(rl.Limits[i].Type)
		if rl.Limits[i].Source != nil {
			rl.Limits[i].Source.Type = provider.Clean(rl.Limits[i].Source.Type)
		}
	}
}

// OrgRateLimits lists organization-level rate limits.
func (c *Client) OrgRateLimits(ctx context.Context) ([]RateLimit, error) {
	return c.listRateLimits(ctx, "/v1/organizations/rate_limits", nil)
}

// WorkspaceRateLimits lists effective rate limits (overrides + inherited) for a workspace.
func (c *Client) WorkspaceRateLimits(ctx context.Context, workspaceID string) ([]RateLimit, error) {
	path := "/v1/organizations/workspaces/" + url.PathEscape(workspaceID) + "/rate_limits"
	return c.listRateLimits(ctx, path, url.Values{"include_inherited": {"true"}})
}

// ListSpendControls implements provider.SpendControlLister.
func (c *Client) ListSpendControls(ctx context.Context, meta provider.TargetMeta, containerIDs []string) ([]model.SpendControl, error) {
	orgLimits, err := c.OrgRateLimits(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]model.SpendControl, 0, len(orgLimits))
	for _, rl := range orgLimits {
		out = append(out, normalizeRateLimit(meta, "org", meta.OrgID, rl))
	}
	for _, id := range containerIDs {
		wsLimits, err := c.WorkspaceRateLimits(ctx, id)
		if err != nil {
			return nil, err
		}
		for _, rl := range wsLimits {
			out = append(out, normalizeRateLimit(meta, "container", id, rl))
		}
	}
	return out, nil
}

func normalizeRateLimit(meta provider.TargetMeta, scopeLevel, scopeID string, rl RateLimit) model.SpendControl {
	id := rl.ID
	if id == "" {
		id = rl.RateLimitID
	}
	entries := make([]model.RateLimitEntry, 0, len(rl.Limits))
	for _, l := range rl.Limits {
		src := ""
		if l.Source != nil {
			src = l.Source.Type
		}
		entries = append(entries, model.RateLimitEntry{
			Type:     l.Type,
			Value:    l.Value,
			OrgLimit: l.OrgLimit,
			Source:   src,
		})
	}
	return model.SpendControl{
		Target:     meta.Target,
		Provider:   meta.Provider,
		OrgID:      meta.OrgID,
		ID:         id,
		ScopeLevel: scopeLevel,
		ScopeID:    scopeID,
		GroupType:  rl.GroupType,
		Models:     rl.Models,
		RateLimits: entries,
	}
}
