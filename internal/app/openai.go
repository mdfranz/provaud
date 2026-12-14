package app

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/provider/openai"
	"github.com/mdfranz/provaud/internal/store"
)

const (
	// PostureAdminKeyUnverified means the audit key may be able to write.
	PostureAdminKeyUnverified = "admin-key-unverified"
	// CheckExcessAdmin marks Admin keys when there are more than maxAdminKeys.
	CheckExcessAdmin = "excess-admin"

	// maxAdminKeys allows one key for this audit and one for administration.
	maxAdminKeys = 2

	classInference = "inference"
	classAdmin     = "admin"
)

// projectArchived is the status of an archived OpenAI project.
const projectArchived = "archived"

// openAIGaps are things this audit does not show.
var openAIGaps = []string{
	"keys whose owner or redacted value OpenAI no longer retains are not listed",
	"staleness is unknown for keys without a last-use timestamp",
	"audit logs are not read: who created, changed or deleted a key, and whether audit logging is on, is unknown",
	"spend limits, member roles and service accounts are not checked: review them in the OpenAI dashboard",
}

// AuditOpenAI lists every project's keys and the Admin keys and checks them.
// Any listing that fails fails the audit.
func AuditOpenAI(ctx context.Context, t config.Target, th model.Thresholds, o Options) (model.Report, error) {
	key, err := t.Credential("admin", o.Getenv)
	if err != nil {
		return model.Report{}, err
	}
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	oo := o.OpenAI
	var rec *store.RecordingTransport
	oo.Transport, rec = wrapTransport(oo.Transport, log, t, o)
	c, err := openai.New(key, oo)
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
	if o.Store != nil {
		if err := o.Store.SetTargetOrgID(ctx, o.RunID, t.Name, org.ID); err != nil {
			log.Warn("update target org id failed", "error", err.Error())
		}
	}

	if err := checkExpectedOrg(t, org.ID); err != nil {
		return model.Report{}, err
	}

	projects, err := c.Projects(ctx)
	if err != nil {
		return model.Report{}, err
	}
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	at := now().UTC()
	var keys []model.Key
	projectIDs := []string{}
	listed := map[string]bool{}
	inline := map[string]model.Principal{}
	archived := 0
	for _, p := range projects {
		projectIDs = append(projectIDs, p.ID)
		// OpenAI refuses to list keys of an archived project.
		if p.Status == projectArchived {
			archived++
			continue
		}
		projectKeys, err := c.ProjectKeys(ctx, p.ID)
		if err != nil {
			return model.Report{}, fmt.Errorf("project keys: %w", err)
		}
		for _, k := range projectKeys {
			listed[k.ID] = true
			if p, ok := inlineOwner(k); ok {
				inline[p.ID] = p
			}
			keys = append(keys, normalizeProjectKey(t, org.ID, p, k, at))
		}
	}
	slices.Sort(projectIDs)

	adminKeys, err := c.AdminKeys(ctx)
	if err != nil {
		return model.Report{}, err
	}
	admins, unplaced := 0, 0
	for _, k := range adminKeys {
		// The endpoint also returns project keys, already listed above.
		if listed[k.ID] {
			continue
		}
		// A project listing is preferred: it also gives the email.
		if o := k.Owner; o != nil && o.ID != "" && o.Name != "" {
			if _, ok := inline[o.ID]; !ok {
				inline[o.ID] = model.Principal{ID: o.ID, Type: o.Type, Name: o.Name}
			}
		}
		n := normalizeAdminKey(t, org.ID, k, at)
		switch {
		case n.Class != classAdmin:
			unplaced++
		case n.Status == model.StatusActive:
			admins++
		}
		keys = append(keys, n)
	}
	meta := provider.TargetMeta{Target: t.Name, Provider: t.Provider, OrgID: org.ID}
	principals, ownerGaps, err := openAIPrincipals(ctx, c, meta, projects, keys, inline)
	if err != nil {
		return model.Report{}, err
	}
	gaps := slices.Clone(openAIGaps)
	gaps = append(gaps, ownerGaps...)
	if archived > 0 {
		noun := "projects"
		if archived == 1 {
			noun = "project"
		}
		gaps = append(gaps, fmt.Sprintf("keys in %d archived %s are not listed: OpenAI lists keys only for active projects", archived, noun))
	}
	if unplaced > 0 {
		gaps = append(gaps, fmt.Sprintf("the Admin key list returned %d project keys whose project and active status could not be confirmed", unplaced))
	}

	report := model.Report{
		Target: t.Name, Provider: t.Provider, OrgID: org.ID, GeneratedAt: at, Thresholds: th,
		Coverage:   model.Coverage{Gaps: gaps, WorkspaceIDs: projectIDs},
		Keys:       audit(keys, openAIChecker(admins), th, at),
		Containers: openai.Containers(meta, projects),
		Principals: principals,
		Posture: &model.Posture{
			CredentialType: "admin_key",
			Findings: []model.Finding{{
				Check: PostureAdminKeyUnverified, Severity: model.Low,
				Detail: "OpenAI does not report whether the audit's Admin key is read-only: confirm its permissions in the dashboard",
			}},
		},
	}
	if o.StateDir != "" {
		report.Changes, err = snapshot(ctx, o.StateDir, report, key)
		if err != nil {
			return model.Report{}, err
		}
	}
	return report, nil
}

func unix(seconds *int64) *time.Time {
	if seconds == nil {
		return nil
	}
	t := time.Unix(*seconds, 0).UTC()
	return &t
}

func openAILastUse(seconds *int64) (*time.Time, string) {
	at := unix(seconds)
	if at == nil {
		return nil, model.LastUsedUnavailable
	}
	return at, model.LastUsedDirect
}

func normalizeProjectKey(t config.Target, orgID string, p openai.Project, k openai.ProjectKey, now time.Time) model.Key {
	lastUse, lastUseSource := openAILastUse(k.LastUsedAt)
	n := model.Key{
		Target: t.Name, Provider: t.Provider, OrgID: orgID, ID: k.ID, Name: k.Name, Hint: k.RedactedValue,
		Class: classInference, ContainerID: p.ID, ContainerName: p.Name, Status: k.Status,
		CreatedAt: time.Unix(k.CreatedAt, 0).UTC(), LastUsedAt: lastUse,
		LastUsedSource: lastUseSource, ExpiresAt: unix(k.ExpiresAt),
	}
	if o := k.Owner; o != nil {
		n.OwnerType = o.Type
		for _, p := range []*openai.Principal{o.User, o.ServiceAccount} {
			if p != nil {
				n.OwnerID = p.ID
				break
			}
		}
	}
	// OpenAI reports expired keys as inactive; say why where it can be told.
	switch {
	case k.DeletedAt != nil:
		n.Status = model.StatusDeleted
	case n.ExpiresAt != nil && !n.ExpiresAt.After(now):
		n.Status = model.StatusExpired
	}
	n.Disabled = n.Status != model.StatusActive
	return n
}

// normalizeAdminKey handles an entry that no project listed.
func normalizeAdminKey(t config.Target, orgID string, k openai.AdminKey, now time.Time) model.Key {
	lastUse, lastUseSource := openAILastUse(k.LastUsedAt)
	n := model.Key{
		Target: t.Name, Provider: t.Provider, OrgID: orgID, ID: k.ID, Name: k.Name, Hint: k.RedactedValue,
		Class: classAdmin, Status: model.StatusActive,
		CreatedAt: time.Unix(k.CreatedAt, 0).UTC(), LastUsedAt: lastUse,
		LastUsedSource: lastUseSource, ExpiresAt: unix(k.ExpiresAt),
	}
	// Redacted Admin keys read "sk-admin***...", without the secret's hyphen.
	if !strings.HasPrefix(k.RedactedValue, strings.TrimSuffix(openai.AdminKeyPrefix, "-")) {
		n.Class, n.Status = classInference, model.StatusUnknown
	}
	if k.Owner != nil {
		n.OwnerID, n.OwnerType = k.Owner.ID, k.Owner.Type
	}
	if n.ExpiresAt != nil && !n.ExpiresAt.After(now) {
		n.Status, n.Disabled = model.StatusExpired, true
	}
	return n
}

// openAIChecker returns the checks for one key, given how many Admin keys are
// active. An unrecognized status is checked as if the key were active.
func openAIChecker(admins int) checker {
	return func(k model.Key, th model.Thresholds, now time.Time) []model.Finding {
		f := []model.Finding{}
		add := func(name string, sev model.Severity, detail string) {
			f = append(f, model.Finding{Check: name, Severity: sev, Detail: detail})
		}
		switch k.Status {
		case model.StatusDeleted, model.StatusUnknown:
			return f
		case model.StatusInactive:
			add(CheckInactive, model.Low, "inactive; delete if no longer needed")
			return f
		case model.StatusExpired:
			add(CheckExpired, model.Low, "expired; delete")
			return f
		}

		var stale bool
		var detail string
		limit := time.Duration(th.StaleDays) * day
		if k.LastUsedAt != nil && now.Sub(k.CreatedAt) > limit {
			stale, detail = staleness(k, limit, now)
		}
		if stale {
			sev := model.Medium
			if k.ExpiresAt == nil {
				sev = model.High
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
		if k.Class == classAdmin && admins > maxAdminKeys {
			add(CheckExcessAdmin, model.Medium, fmt.Sprintf("one of %d active Admin keys", admins))
		}
		return f
	}
}
