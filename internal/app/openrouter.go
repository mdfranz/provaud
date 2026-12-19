// Package app orchestrates collection, normalization and checks. It returns
// data and never prints.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/logging"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
	"github.com/mdfranz/provaud/internal/provider/openai"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
	"github.com/mdfranz/provaud/internal/store"
)

// Options carries dependencies. Zero values select production defaults.
type Options struct {
	Getenv        func(string) string
	Log           *slog.Logger
	OpenRouter    openrouter.Options
	Anthropic     anthropic.Options
	OpenAI        openai.Options
	Now           func() time.Time
	StateDir      string
	RunID         string
	Store         store.StateStore
	TargetOptions func(config.Target, Options) Options
	// UsageLookbackDays overrides how many days of provider usage history to read.
	// Zero selects the provider default; UsageLookbackMax reads as far back as the API allows.
	UsageLookbackDays int
}

func wrapTransport(base http.RoundTripper, log *slog.Logger, t config.Target, o Options) (http.RoundTripper, *store.RecordingTransport) {
	targetLog := log.With("target", t.Name, "provider", t.Provider)
	var rec *store.RecordingTransport
	if o.Store != nil {
		rec = &store.RecordingTransport{
			Base:     base,
			Store:    o.Store,
			Log:      targetLog,
			RunID:    o.RunID,
			Target:   t.Name,
			Provider: t.Provider,
			Now:      o.Now,
		}
		base = rec
	}
	return logging.Transport{Base: base, Log: targetLog}, rec
}

// openRouterGaps are things its API can never show.
var openRouterGaps = []string{
	"management keys are not listed: review them in the OpenRouter console",
	"OpenRouter has no audit log: who created, changed or deleted a key is unknown",
}

// AuditOpenRouter lists workspaces and their keys and checks them. The report
// is complete for the coverage it states, or there is an error.
func AuditOpenRouter(ctx context.Context, t config.Target, th model.Thresholds, o Options) (model.Report, error) {
	key, err := t.Credential("management", o.Getenv)
	if err != nil {
		return model.Report{}, err
	}
	if err := checkExpectedOrg(t, ""); err != nil {
		return model.Report{}, err
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ro := o.OpenRouter
	ro.Transport, _ = wrapTransport(ro.Transport, log, t, o)
	c := openrouter.New(key, ro)

	coverage := model.Coverage{Gaps: openRouterGaps}
	workspaceIDs := map[string]bool{}
	var all []openrouter.Key
	ws, err := c.Workspaces(ctx)
	var apiErr *openrouter.APIError
	switch {
	case errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden && !apiErr.AfterFirstPage:
		coverage.Partial = true
		coverage.Reason = "cannot list workspaces; only this credential's own or default workspace is covered (" + apiErr.Message + ")"
		keys, err := c.Keys(ctx, "")
		if err != nil {
			return model.Report{}, err
		}
		all = keys
		for _, k := range keys {
			if k.WorkspaceID != "" {
				workspaceIDs[k.WorkspaceID] = true
			}
		}
	case err != nil:
		return model.Report{}, err
	case len(ws) == 0:
		return model.Report{}, errors.New("openrouter: no workspaces returned")
	default:
		for _, w := range ws {
			if w.ID == "" {
				return model.Report{}, errors.New("openrouter: workspace identifier is empty")
			}
			workspaceIDs[w.ID] = true
			keys, err := c.Keys(ctx, w.ID)
			if err != nil {
				return model.Report{}, fmt.Errorf("workspace keys: %w", err)
			}
			for i := range keys {
				if keys[i].WorkspaceID == "" {
					keys[i].WorkspaceID = w.ID
				}
			}
			all = append(all, keys...)
		}
	}

	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	at := now().UTC()
	coverage.WorkspaceIDs = make([]string, 0, len(workspaceIDs))
	for id := range workspaceIDs {
		coverage.WorkspaceIDs = append(coverage.WorkspaceIDs, id)
	}
	slices.Sort(coverage.WorkspaceIDs)
	normalized := normalize(t, ws, all, at)
	orgData, err := collectOpenRouterOrg(ctx, c, t, coverage.WorkspaceIDs, normalized)
	if err != nil {
		return model.Report{}, err
	}
	coverage.Gaps = append(slices.Clone(coverage.Gaps), orgData.gaps...)
	// A key-less workspace is still covered once its settings could be read.
	for _, id := range orgData.workspaceIDs {
		if !slices.Contains(coverage.WorkspaceIDs, id) {
			coverage.WorkspaceIDs = append(coverage.WorkspaceIDs, id)
		}
	}
	slices.Sort(coverage.WorkspaceIDs)
	report := model.Report{
		Target: t.Name, Provider: t.Provider, GeneratedAt: at, Thresholds: th, Coverage: coverage,
		Keys:        audit(normalized, openRouterChecker(orgData), th, at),
		Containers:  orgData.containers,
		Principals:  orgData.principals,
		OrgFindings: orgData.findings,
	}
	if o.StateDir != "" {
		report.Changes, err = snapshot(ctx, o.StateDir, &report, key, openRouterChecker(orgData))
		if err != nil {
			return model.Report{}, err
		}
	}
	return report, nil
}

func normalize(t config.Target, workspaces []openrouter.Workspace, keys []openrouter.Key, now time.Time) []model.Key {
	names := map[string]string{}
	for _, w := range workspaces {
		names[w.ID] = w.Name
	}
	out := make([]model.Key, 0, len(keys))
	for _, k := range keys {
		n := model.Key{
			Target: t.Name, Provider: t.Provider, ID: k.Hash, Name: k.Name, Hint: k.Label, Class: "inference",
			ContainerID: k.WorkspaceID, ContainerName: names[k.WorkspaceID], Status: model.StatusActive,
			Disabled:  k.Disabled,
			CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt, LastUsedSource: model.LastUsedDirect,
			ExpiresAt: k.ExpiresAt, SpendLimitUSD: k.Limit, LimitHasBYOK: k.IncludeBYOKInLimit,
			UsageUSD: &k.Usage, BYOKUsageUSD: &k.BYOKUsage,
		}
		if k.CreatorUserID != nil {
			n.CreatedBy, n.CreatedByType = *k.CreatorUserID, "user"
		}
		if k.LimitReset != nil {
			n.LimitReset = *k.LimitReset
		}
		// Without a timestamp, a key with spend or one older than tracking may
		// have been used before it began, free calls included.
		if k.LastUsedAt == nil && (k.Usage > 0 || k.BYOKUsage > 0 || k.CreatedAt.Before(lastUsedSince)) {
			n.LastUsedSource = model.LastUsedUnavailable
		}
		switch {
		case k.ExpiresAt != nil && !k.ExpiresAt.After(now):
			n.Status = model.StatusExpired
		case k.Disabled:
			n.Status = model.StatusDisabled
		}
		for _, tag := range k.Tags {
			s := tag.Key
			if tag.Value != nil {
				s += "=" + *tag.Value
			}
			n.Tags = append(n.Tags, s)
		}
		out = append(out, n)
	}
	return out
}
