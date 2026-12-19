package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/model"
)

func TestSnapshotsSaveAndLatestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	history, err := OpenSnapshots(dir, "openai", "openai")
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	lastUsed := time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	limit := 25.5
	count := 1

	want := Snapshot{
		OrgID:        "org_EXAMPLE",
		GeneratedAt:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Partial:      false,
		WorkspaceIDs: []string{"proj_EXAMPLE"},
		Keys: []model.SnapshotKey{{
			Target:         "openai",
			Provider:       "openai",
			OrgID:          "org_EXAMPLE",
			ID:             "key_EXAMPLE",
			Name:           "example-key",
			Hint:           "sk-proj-***EXAMPLE",
			Class:          "inference",
			ContainerID:    "proj_EXAMPLE",
			ContainerName:  "example-project",
			CreatedBy:      "user-EXAMPLE",
			CreatedByType:  "user",
			OwnerID:        "user-EXAMPLE",
			OwnerType:      "user",
			Status:         model.StatusActive,
			CreatedAt:      created,
			LastUsedAt:     &lastUsed,
			LastUsedSource: model.LastUsedDirect,
			ExpiresAt:      &expires,
			SpendLimitUSD:  &limit,
			LimitReset:     "monthly",
			LimitHasBYOK:   true,
			Tags:           []string{"env=example"},
			Findings: []model.Finding{{
				Check:    "old",
				Severity: model.Medium,
				Detail:   "created 61 days ago",
			}},
		}},
		Principals: []model.Principal{{
			Target:   "openai",
			Provider: "openai",
			OrgID:    "org_EXAMPLE",
			ID:       "user-EXAMPLE",
			Type:     "user",
			Email:    "person@example.com",
			Name:     "Example Person",
			Role:     "owner",
			Status:   "active",
			KeyCount: &count,
		}},
	}
	if err := history.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := history.Latest()
	if err != nil || got == nil {
		t.Fatalf("Latest() = %+v, %v", got, err)
	}
	if got.Version != snapshotVersion || got.OrgID != want.OrgID || !got.GeneratedAt.Equal(want.GeneratedAt) {
		t.Fatalf("metadata mismatch: %+v", got)
	}
	if len(got.Keys) != 1 || len(got.Principals) != 1 {
		t.Fatalf("counts mismatch: keys=%d principals=%d", len(got.Keys), len(got.Principals))
	}
	gk := got.Keys[0]
	if gk.Hint != "sk-proj-***EXAMPLE" || gk.Class != "inference" || gk.ContainerName != "example-project" ||
		gk.OwnerType != "user" || !gk.CreatedAt.Equal(created) || gk.LastUsedAt == nil || !gk.LastUsedAt.Equal(lastUsed) ||
		gk.LastUsedSource != model.LastUsedDirect || len(gk.Tags) != 1 || len(gk.Findings) != 1 {
		t.Errorf("round-trip key mismatch: %+v", gk)
	}
	gp := got.Principals[0]
	if gp.Email != "person@example.com" || gp.Name != "Example Person" || gp.KeyCount == nil || *gp.KeyCount != 1 {
		t.Errorf("round-trip principal mismatch: %+v", gp)
	}
}

func TestSnapshotsLoadsLegacyV1AndRejectsUnsupported(t *testing.T) {
	dir := t.TempDir()
	history, err := OpenSnapshots(dir, "openrouter", "openrouter")
	if err != nil {
		t.Fatal(err)
	}
	snapDir := filepath.Join(dir, "snapshots", "openrouter", "openrouter")
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := `{
  "version": 1,
  "generated_at": "2026-11-01T00:00:00Z",
  "partial": false,
  "workspace_ids": ["example-a"],
  "keys": [
    {
      "key_id": "key_EXAMPLE",
      "name": "example-key",
      "container_id": "example-a",
      "disabled": false,
      "expires_at": null,
      "spend_limit_usd": null,
      "limit_reset": "",
      "limit_includes_byok": false
    }
  ]
}`
	legacyPath := filepath.Join(snapDir, "20261101T000000.000000000Z-legacy.snapshot.json")
	if err := os.WriteFile(legacyPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := history.Latest()
	if err != nil || got == nil {
		t.Fatalf("Latest() on v1 snapshot = %+v, %v", got, err)
	}
	if got.Version != 1 || len(got.Keys) != 1 || got.Keys[0].ID != "key_EXAMPLE" {
		t.Errorf("unexpected v1 snapshot: %+v", got)
	}

	for _, badVersion := range []string{"0", "3"} {
		badPath := filepath.Join(snapDir, "20261201T000000.000000000Z-bad.snapshot.json")
		bad := `{"version":` + badVersion + `,"generated_at":"2026-12-01T00:00:00Z","partial":false,"workspace_ids":[],"keys":[]}`
		if err := os.WriteFile(badPath, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := history.Latest(); err == nil {
			t.Errorf("version %s was accepted", badVersion)
		}
		_ = os.Remove(badPath)
	}
}
