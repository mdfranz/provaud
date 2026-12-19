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
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
	"github.com/mdfranz/provaud/internal/store"
)

// Posture check names.
const (
	PostureAdminKeyWritable  = "admin-key-writable"
	PostureComplianceOff     = "compliance-api-disabled"
	PostureComplianceUnknown = "compliance-api-unknown"
)

// anthropicGaps are things this audit can never show.
var anthropicGaps = []string{
	"Admin API keys are not listed by /api_keys: review them in the Claude Console",
	"per-key spend limits do not exist: review workspace limits in the Claude Console",
}

// Gaps that depend on whether usage analytics could be read.
const (
	gapInferredUse = "last use is inferred from daily usage analytics, which lag 4 to 24 hours and attribute keys only on Claude Console organizations"
	gapIncomplete  = "usage data does not cover the stale window, so keys with no recorded use were not flagged stale"
)

// AuditAnthropic lists the organization's API keys and checks them.
func AuditAnthropic(ctx context.Context, t config.Target, th model.Thresholds, o Options) (model.Report, error) {
	key, err := t.Credential("admin", o.Getenv)
	if err != nil {
		return model.Report{}, err
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ao := o.Anthropic
	var rec *store.RecordingTransport
	ao.Transport, rec = wrapTransport(ao.Transport, log, t, o)
	c, err := anthropic.New(key, ao)
	if err != nil {
		return model.Report{}, err
	}

	org, err := c.Organization(ctx)
	if err != nil {
		return model.Report{}, err
	}
	if rec != nil {
		rec.SetOrgID(org.ID)
	}
	if o.Store != nil && org.ID != "" {
		if err := o.Store.SetTargetOrgID(ctx, o.RunID, t.Name, org.ID); err != nil {
			log.Warn("update target org id failed", "error", err.Error())
		}
	}
	if err := checkExpectedOrg(t, org.ID); err != nil {
		return model.Report{}, err
	}
	posture, err := anthropicPosture(ctx, c)
	if err != nil {
		return model.Report{}, err
	}
	keys, err := c.APIKeys(ctx)
	if err != nil {
		return model.Report{}, err
	}
	meta := provider.TargetMeta{Target: t.Name, Provider: t.Provider, OrgID: org.ID}
	orgData, err := collectAnthropicOrg(ctx, c, meta)
	if err != nil {
		return model.Report{}, err
	}

	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	at := now().UTC()
	normalized := normalizeAnthropic(t, org.ID, keys, orgData.ctx.workspaceNames, at)
	window, usageGaps, reason, err := applyUsage(ctx, c, normalized, th.StaleDays, o.UsageLookbackDays, at)
	if err != nil {
		return model.Report{}, err
	}
	gaps := slices.Clone(anthropicGaps)
	gaps = append(gaps, orgData.gaps...)
	// staleAsOf is when the data can show a key was idle for the whole
	// threshold, or zero if it cannot.
	var staleAsOf time.Time
	if window == nil {
		th.NoStale = true
		gaps = append(gaps, "last use is unavailable, so no stale check ran: "+reason)
	} else {
		gaps = append(gaps, gapInferredUse)
		limit := time.Duration(th.StaleDays) * day
		if window.Complete && !window.Start.After(window.CoveredThrough.Add(-limit)) {
			staleAsOf = window.CoveredThrough
		} else {
			gaps = append(gaps, gapIncomplete)
		}
		gaps = append(gaps, usageGaps...)
	}
	ids := []string{}
	for _, ws := range orgData.containers {
		if ws.ID != "" && !slices.Contains(ids, ws.ID) {
			ids = append(ids, ws.ID)
		}
	}
	for _, k := range normalized {
		if k.ContainerID != "" && !slices.Contains(ids, k.ContainerID) {
			ids = append(ids, k.ContainerID)
		}
	}
	slices.Sort(ids)
	report := model.Report{
		Target: t.Name, Provider: t.Provider, OrgID: org.ID, GeneratedAt: at, Thresholds: th,
		Coverage:      model.Coverage{Gaps: gaps, WorkspaceIDs: ids},
		Keys:          audit(normalized, anthropicChecker(staleAsOf, orgData.ctx), th, at),
		Containers:    orgData.containers,
		Principals:    orgData.principals,
		Invites:       orgData.invites,
		SpendControls: orgData.spendControls,
		OrgFindings:   checkAnthropicOrg(orgData.principals, orgData.invites, at),
		Posture:       &posture,
		Usage:         window,
	}
	if o.StateDir != "" {
		report.Changes, err = snapshot(ctx, o.StateDir, &report, key, anthropicChecker(staleAsOf, orgData.ctx))
		if err != nil {
			return model.Report{}, err
		}
	}
	return report, nil
}

// anthropicPosture reads the Compliance API state. A refusal is a gap in what
// is known, not a reason to abandon the key audit.
func anthropicPosture(ctx context.Context, c *anthropic.Client) (model.Posture, error) {
	p := model.Posture{
		CredentialType: "console_admin_key",
		Findings: []model.Finding{{
			Check: PostureAdminKeyWritable, Severity: model.Medium,
			Detail: "the audit's Console Admin key is not read-only and may hold Safety Cases review scopes",
		}},
	}
	state, err := c.ComplianceState(ctx)
	var apiErr *anthropic.APIError
	switch {
	case errors.As(err, &apiErr) && (apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusNotFound):
		p.Findings = append(p.Findings, model.Finding{
			Check: PostureComplianceUnknown, Severity: model.Low,
			Detail: "cannot read compliance settings (" + apiErr.Message + ")",
		})
	case err != nil:
		return p, err
	default:
		enabled := state == "enabled"
		p.AuditLogEnabled = &enabled
		if !enabled {
			p.Findings = append(p.Findings, model.Finding{
				Check: PostureComplianceOff, Severity: model.High,
				Detail: "the Compliance API is " + state + ": no activity is recorded, and there is no backfill",
			})
		}
	}
	slices.SortStableFunc(p.Findings, func(a, b model.Finding) int { return b.Severity.Rank() - a.Severity.Rank() })
	return p, nil
}

func normalizeAnthropic(t config.Target, orgID string, keys []anthropic.Key, wsNames map[string]string, now time.Time) []model.Key {
	out := make([]model.Key, 0, len(keys))
	for _, k := range keys {
		n := model.Key{
			Target: t.Name, Provider: t.Provider, OrgID: orgID, ID: k.ID, Name: k.Name, Hint: k.PartialKeyHint,
			Class: "inference", ContainerID: k.Scope.WorkspaceID, ContainerName: wsNames[k.Scope.WorkspaceID],
			Status: k.Status, Disabled: k.Status != model.StatusActive,
			CreatedAt: k.CreatedAt, ExpiresAt: k.ExpiresAt, LastUsedSource: model.LastUsedUnavailable,
		}
		if k.CreatedBy != nil {
			n.CreatedBy = k.CreatedBy.ID
			n.CreatedByType = k.CreatedBy.Type
		}
		if p := k.Principal; p != nil {
			switch p.Type {
			case "user_actor":
				n.OwnerID, n.OwnerType = p.UserID, "user"
			case "service_account_actor":
				n.OwnerID, n.OwnerType = p.ServiceAccountID, "service_account"
			}
		}
		if n.Status == model.StatusActive && k.ExpiresAt != nil && !k.ExpiresAt.After(now) {
			n.Status, n.Disabled = model.StatusExpired, true
		}
		out = append(out, n)
	}
	return out
}

// anthropicChecker returns the checks for one key. An unrecognized status is
// checked as if the key were active. Staleness is judged as of staleAsOf, and
// not at all if that is zero.
func anthropicChecker(staleAsOf time.Time, org anthropicOrgContext) checker {
	return func(k model.Key, th model.Thresholds, now time.Time) []model.Finding {
		f := []model.Finding{}
		add := func(name string, sev model.Severity, detail string) {
			f = append(f, model.Finding{Check: name, Severity: sev, Detail: detail})
		}
		switch k.Status {
		case model.StatusArchived:
			return f // permanent: there is nothing left to do
		case model.StatusInactive:
			add(CheckInactive, model.Low, "inactive; archive if no longer needed")
			return f
		case model.StatusExpired:
			add(CheckExpired, model.Low, "expired; archive")
			return f
		}

		// Recorded use older than the threshold is only the latest use if the
		// data since then is complete, so both cases need coverage.
		limit := time.Duration(th.StaleDays) * day
		stale := !staleAsOf.IsZero() && staleAsOf.Sub(k.CreatedAt) > limit &&
			(k.LastUsedAt == nil || staleAsOf.Sub(*k.LastUsedAt) > limit)
		if stale {
			sev := model.Medium
			if k.ExpiresAt == nil {
				sev = model.High
			}
			cutoff := staleAsOf.UTC().Format(time.RFC3339)
			detail := fmt.Sprintf("no use in the %d days before %s", th.StaleDays, cutoff)
			if k.LastUsedAt != nil {
				detail = fmt.Sprintf("idle %d days as of %s", int(staleAsOf.Sub(*k.LastUsedAt)/day), cutoff)
			}
			add(CheckStale, sev, detail)
		}
		if k.ExpiresAt == nil {
			add(CheckNoExpiry, model.Medium, "never expires")
		}
		if detail, soon := expiringSoon(k, th, now); soon {
			// A stale key can simply lapse; one in use needs a replacement.
			sev := model.Medium
			if stale {
				sev = model.Low
			}
			add(CheckExpiring, sev, detail)
		}
		if detail, old := tooOld(k, th, now); old {
			add(CheckOld, model.Medium, detail)
		}
		f = append(f, checkAnthropicKeyOrg(k, org)...)
		return f
	}
}
