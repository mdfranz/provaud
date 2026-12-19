package app

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/secrets"
	"github.com/mdfranz/provaud/internal/store"
)

// snapshot compares the report with the previous snapshot and saves a new one.
// check is the provider's checker: when carry-forward restores a last_used_at,
// the keys are audited again so findings agree with the value the report shows.
func snapshot(ctx context.Context, dir string, report *model.Report, credential secrets.Secret, check checker) (*model.SnapshotDiff, error) {
	history, err := store.OpenSnapshots(dir, report.Provider, report.Target)
	if err != nil {
		return nil, err
	}
	previous, err := history.Latest()
	if err != nil {
		return nil, err
	}
	// A different organization would read as every key replaced, and may mean
	// the wrong credential was used.
	if previous != nil && previous.OrgID != report.OrgID {
		return nil, errors.New("the credential reached a different organization than the previous snapshot; use another --state-dir if this is intended")
	}
	if carryForwardLastUsed(previous, report) {
		keys := make([]model.Key, len(report.Keys))
		for i, k := range report.Keys {
			keys[i] = k.Key
		}
		report.Keys = audit(keys, check, report.Thresholds, report.GeneratedAt)
	}
	current, err := captureSnapshot(*report, credential)
	if err != nil {
		return nil, err
	}
	diff := compareSnapshots(previous, current)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := history.Save(current); err != nil {
		return nil, err
	}
	return &diff, nil
}

// carryForwardLastUsed restores a key's previous last_used_at when the
// provider stops returning one (e.g., deleted OpenAI keys). Values are never
// carried across organizations, partial snapshots, or disjoint workspaces. It
// reports whether any key changed.
func carryForwardLastUsed(previous *store.Snapshot, report *model.Report) bool {
	if previous == nil || previous.OrgID != report.OrgID {
		return false
	}
	if previous.Partial || report.Coverage.Partial {
		return false
	}
	if report.OrgID == "" && !overlaps(previous.WorkspaceIDs, report.Coverage.WorkspaceIDs) {
		return false
	}
	prevLastUsed := make(map[string]time.Time, len(previous.Keys))
	for _, k := range previous.Keys {
		if k.LastUsedAt == nil {
			continue
		}
		if k.OrgID != "" && report.OrgID != "" && k.OrgID != report.OrgID {
			continue
		}
		prevLastUsed[k.ID] = *k.LastUsedAt
	}
	changed := false
	for i := range report.Keys {
		k := &report.Keys[i]
		if k.LastUsedAt != nil {
			continue
		}
		if at, ok := prevLastUsed[k.ID]; ok {
			carried := at
			k.LastUsedAt = &carried
			k.LastUsedSource = model.LastUsedCarriedForward
			changed = true
		}
	}
	return changed
}

func captureSnapshot(report model.Report, credential secrets.Secret) (store.Snapshot, error) {
	current := store.Snapshot{
		OrgID:        report.OrgID,
		GeneratedAt:  report.GeneratedAt,
		Partial:      report.Coverage.Partial,
		WorkspaceIDs: slices.Clone(report.Coverage.WorkspaceIDs),
		Keys:         make([]model.SnapshotKey, 0, len(report.Keys)),
	}
	value := credential.Reveal()
	if containsSecret(report.OrgID, value) {
		return store.Snapshot{}, errors.New("organization identifier contains the audit credential")
	}
	for _, id := range current.WorkspaceIDs {
		if containsSecret(id, value) {
			return store.Snapshot{}, errors.New("workspace identifier contains the audit credential")
		}
	}
	seen := make(map[string]bool, len(report.Keys))
	for _, k := range report.Keys {
		if k.ID == "" || seen[k.ID] {
			return store.Snapshot{}, errors.New("cannot snapshot inventory with a missing or duplicate key identifier")
		}
		if anyContainsSecret(value,
			k.Target, k.Provider, k.OrgID, k.ID, k.Hint, k.Class,
			k.ContainerID, k.CreatedBy, k.CreatedByType, k.OwnerID, k.OwnerType,
			k.Status, k.LastUsedSource,
		) {
			return store.Snapshot{}, errors.New("key metadata contains the audit credential")
		}
		seen[k.ID] = true

		var tags []string
		if len(k.Tags) > 0 {
			tags = make([]string, len(k.Tags))
			for i, tag := range k.Tags {
				tags[i] = redactSecret(tag, value)
			}
		}
		var findings []model.Finding
		if len(k.Findings) > 0 {
			findings = make([]model.Finding, len(k.Findings))
			for i, f := range k.Findings {
				if containsSecret(f.Check, value) || containsSecret(string(f.Severity), value) {
					return store.Snapshot{}, errors.New("finding metadata contains the audit credential")
				}
				findings[i] = model.Finding{
					Check:    f.Check,
					Severity: f.Severity,
					Detail:   redactSecret(f.Detail, value),
				}
			}
		}

		// Per-key usage and cost (UsageUSD, BYOKUsageUSD) are intentionally omitted.
		key := model.SnapshotKey{
			Target:         k.Target,
			Provider:       k.Provider,
			OrgID:          k.OrgID,
			ID:             k.ID,
			Name:           redactSecret(k.Name, value),
			Hint:           k.Hint,
			Class:          k.Class,
			ContainerID:    k.ContainerID,
			ContainerName:  redactSecret(k.ContainerName, value),
			CreatedBy:      k.CreatedBy,
			CreatedByType:  k.CreatedByType,
			OwnerID:        k.OwnerID,
			OwnerType:      k.OwnerType,
			Status:         k.Status,
			Disabled:       k.Disabled,
			CreatedAt:      k.CreatedAt,
			LastUsedAt:     copyPtr(k.LastUsedAt),
			LastUsedSource: k.LastUsedSource,
			ExpiresAt:      copyPtr(k.ExpiresAt),
			SpendLimitUSD:  copyPtr(k.SpendLimitUSD),
			LimitReset:     redactSecret(k.LimitReset, value),
			LimitHasBYOK:   k.LimitHasBYOK,
			Tags:           tags,
			Findings:       findings,
		}
		current.Keys = append(current.Keys, key)
	}
	if len(report.Principals) > 0 {
		current.Principals = make([]model.Principal, 0, len(report.Principals))
		for _, p := range report.Principals {
			if anyContainsSecret(value,
				p.Target, p.Provider, p.OrgID, p.ID, p.Type,
				p.Role, p.Status, p.ContainerID,
			) {
				return store.Snapshot{}, errors.New("principal metadata contains the audit credential")
			}
			current.Principals = append(current.Principals, model.Principal{
				Target:      p.Target,
				Provider:    p.Provider,
				OrgID:       p.OrgID,
				ID:          p.ID,
				Type:        p.Type,
				Email:       redactSecret(p.Email, value),
				Name:        redactSecret(p.Name, value),
				Role:        p.Role,
				Status:      p.Status,
				AddedAt:     copyPtr(p.AddedAt),
				ContainerID: p.ContainerID,
				KeyCount:    copyPtr(p.KeyCount),
			})
		}
	}
	return current, nil
}

func containsSecret(s, value string) bool {
	return value != "" && strings.Contains(s, value)
}

func anyContainsSecret(value string, fields ...string) bool {
	if value == "" {
		return false
	}
	for _, s := range fields {
		if strings.Contains(s, value) {
			return true
		}
	}
	return false
}

func redactSecret(s, value string) string {
	if value == "" {
		return s
	}
	return strings.ReplaceAll(s, value, "[redacted]")
}

func copyPtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func compareSnapshots(previous *store.Snapshot, current store.Snapshot) model.SnapshotDiff {
	diff := model.SnapshotDiff{
		New: []model.SnapshotKey{}, Vanished: []model.SnapshotKey{}, Changed: []model.KeyChange{},
		Note: "Keys created and deleted between runs are missed.",
	}
	if previous == nil {
		diff.Status = model.SnapshotNoBaseline
		return diff
	}
	diff.BaselineAt = &previous.GeneratedAt
	switch {
	case previous.Partial != current.Partial:
		diff.Status, diff.Reason = model.SnapshotSkipped, "coverage changed between workspace and organization scope"
		return diff
	case current.OrgID == "" && !overlaps(previous.WorkspaceIDs, current.WorkspaceIDs):
		diff.Status, diff.Reason = model.SnapshotSkipped, "no workspace IDs overlap with the previous snapshot"
		return diff
	}
	diff.Status = model.SnapshotCompared
	before := make(map[string]model.SnapshotKey, len(previous.Keys))
	for _, key := range previous.Keys {
		before[key.ID] = key
	}
	for _, key := range current.Keys {
		old, ok := before[key.ID]
		if !ok {
			diff.New = append(diff.New, key)
			continue
		}
		delete(before, key.ID)
		if fields := changedFields(old, key, previous.Version, previous.OrgID); len(fields) > 0 {
			diff.Changed = append(diff.Changed, model.KeyChange{Before: old, After: key, Fields: fields})
		}
	}
	for _, id := range slices.Sorted(maps.Keys(before)) {
		diff.Vanished = append(diff.Vanished, before[id])
	}
	return diff
}

// Coverage workspace IDs are sorted before the snapshot is captured.
func overlaps(previous, current []string) bool {
	for _, id := range previous {
		if _, found := slices.BinarySearch(current, id); found {
			return true
		}
	}
	return false
}

func changedFields(before, after model.SnapshotKey, previousVersion int, previousOrgID string) []string {
	var fields []string
	// Legacy v1 snapshots for org-less providers omitted status and owner_id,
	// and all v1 snapshots omitted owner_type; skip those to avoid false diffs.
	legacyOrgless := previousVersion == 1 && previousOrgID == ""
	if !legacyOrgless && before.Status != after.Status {
		fields = append(fields, "status")
	}
	if !legacyOrgless && before.OwnerID != after.OwnerID {
		fields = append(fields, "owner_id")
	}
	if previousVersion >= 2 && before.OwnerType != after.OwnerType {
		fields = append(fields, "owner_type")
	}
	if before.Disabled != after.Disabled {
		fields = append(fields, "disabled")
	}
	if !equalOptional(before.SpendLimitUSD, after.SpendLimitUSD, func(a, b float64) bool { return a == b }) {
		fields = append(fields, "spend_limit_usd")
	}
	if before.LimitReset != after.LimitReset {
		fields = append(fields, "limit_reset")
	}
	if before.LimitHasBYOK != after.LimitHasBYOK {
		fields = append(fields, "limit_includes_byok")
	}
	if !equalOptional(before.ExpiresAt, after.ExpiresAt, time.Time.Equal) {
		fields = append(fields, "expires_at")
	}
	if before.Name != after.Name {
		fields = append(fields, "name")
	}
	if before.ContainerID != after.ContainerID {
		fields = append(fields, "container_id")
	}
	return fields
}

func equalOptional[T any](a, b *T, equal func(T, T) bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return equal(*a, *b)
}
