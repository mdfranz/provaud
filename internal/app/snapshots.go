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

func snapshot(ctx context.Context, dir string, report model.Report, credential secrets.Secret) (*model.SnapshotDiff, error) {
	history, err := store.OpenSnapshots(dir, report.Provider, report.Target)
	if err != nil {
		return nil, err
	}
	current, err := captureSnapshot(report, credential)
	if err != nil {
		return nil, err
	}
	previous, err := history.Latest()
	if err != nil {
		return nil, err
	}
	// A different organization would read as every key replaced, and may mean
	// the wrong credential was used.
	if previous != nil && previous.OrgID != current.OrgID {
		return nil, errors.New("the credential reached a different organization than the previous snapshot; use another --state-dir if this is intended")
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

func captureSnapshot(report model.Report, credential secrets.Secret) (store.Snapshot, error) {
	current := store.Snapshot{
		OrgID:        report.OrgID,
		GeneratedAt:  report.GeneratedAt,
		Partial:      report.Coverage.Partial,
		WorkspaceIDs: report.Coverage.WorkspaceIDs,
		Keys:         make([]model.SnapshotKey, 0, len(report.Keys)),
	}
	value := credential.Reveal()
	for _, id := range current.WorkspaceIDs {
		if strings.Contains(id, value) {
			return store.Snapshot{}, errors.New("workspace identifier contains the audit credential")
		}
	}
	seen := make(map[string]bool, len(report.Keys))
	for _, k := range report.Keys {
		if k.ID == "" || seen[k.ID] {
			return store.Snapshot{}, errors.New("cannot snapshot inventory with a missing or duplicate key identifier")
		}
		if strings.Contains(k.ID, value) || strings.Contains(k.ContainerID, value) {
			return store.Snapshot{}, errors.New("key identifier or workspace contains the audit credential")
		}
		if strings.Contains(k.OwnerID, value) || strings.Contains(k.Status, value) {
			return store.Snapshot{}, errors.New("key owner or status contains the audit credential")
		}
		seen[k.ID] = true
		key := model.SnapshotKey{
			ID: k.ID, Name: strings.ReplaceAll(k.Name, value, "[redacted]"), ContainerID: k.ContainerID,
			Disabled: k.Disabled, ExpiresAt: k.ExpiresAt, SpendLimitUSD: k.SpendLimitUSD,
			LimitReset: strings.ReplaceAll(k.LimitReset, value, "[redacted]"), LimitHasBYOK: k.LimitHasBYOK,
		}
		// Only organization-scoped providers record these: adding them to
		// workspace snapshots would report every older key as changed.
		if report.OrgID != "" {
			key.Status, key.OwnerID = k.Status, k.OwnerID
		}
		current.Keys = append(current.Keys, key)
	}
	return current, nil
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
		if fields := changedFields(old, key); len(fields) > 0 {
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

func changedFields(before, after model.SnapshotKey) []string {
	var fields []string
	if before.Status != after.Status {
		fields = append(fields, "status")
	}
	if before.OwnerID != after.OwnerID {
		fields = append(fields, "owner_id")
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
