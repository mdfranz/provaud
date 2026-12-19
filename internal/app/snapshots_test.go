package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/secrets"
	"github.com/mdfranz/provaud/internal/store"
)

func testReport(now time.Time, opts ...func(*model.Report)) model.Report {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	created := base.AddDate(0, -1, 0)
	lastUsed := base.AddDate(0, 0, -3)
	expires := base.AddDate(0, 6, 0)
	limit := 50.0
	usage := 12.34
	byok := 1.25
	keyCount := 1
	r := model.Report{
		Target:      "openai",
		Provider:    "openai",
		OrgID:       "org_EXAMPLE",
		GeneratedAt: now,
		Coverage:    model.Coverage{WorkspaceIDs: []string{"proj_EXAMPLE"}},
		Keys: []model.AuditedKey{{
			Key: model.Key{
				Target:         "openai",
				Provider:       "openai",
				OrgID:          "org_EXAMPLE",
				ID:             "key_EXAMPLE",
				Name:           "example-key",
				Hint:           "sk-proj-***EXAMPLE",
				Class:          "inference",
				ContainerID:    "proj_EXAMPLE",
				ContainerName:  "example-project",
				CreatedBy:      "user-CREATOR",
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
				UsageUSD:       &usage,
				BYOKUsageUSD:   &byok,
				Tags:           []string{"team=example"},
			},
			Findings: []model.Finding{{
				Check:    CheckNoLimit,
				Severity: model.High,
				Detail:   "no spend limit",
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
			KeyCount: &keyCount,
		}},
	}
	for _, opt := range opts {
		opt(&r)
	}
	return r
}

func TestSnapshotFullRecordAndOmittedUsage(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cred := secrets.New("sk-EXAMPLE-SECRET")
	report := testReport(now)

	diff, err := snapshot(context.Background(), dir, &report, cred, check)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Status != model.SnapshotNoBaseline {
		t.Fatalf("status = %q", diff.Status)
	}

	files, err := filepath.Glob(filepath.Join(dir, "snapshots", "openai", "openai", "*.snapshot.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("snapshot files = %v, %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"sk-EXAMPLE-SECRET", "usage_usd", "byok_usage_usd"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Errorf("snapshot JSON unexpectedly contains %q", forbidden)
		}
	}

	history, err := store.OpenSnapshots(dir, "openai", "openai")
	if err != nil {
		t.Fatal(err)
	}
	saved, err := history.Latest()
	if err != nil || saved == nil {
		t.Fatalf("Latest() = %+v, %v", saved, err)
	}
	if len(saved.Keys) != 1 || len(saved.Principals) != 1 {
		t.Fatalf("saved counts: keys=%d principals=%d", len(saved.Keys), len(saved.Principals))
	}
	sk := saved.Keys[0]
	wantKey := report.Keys[0]
	if sk.Target != wantKey.Target || sk.Provider != wantKey.Provider || sk.OrgID != wantKey.OrgID ||
		sk.ID != wantKey.ID || sk.Name != wantKey.Name || sk.Hint != wantKey.Hint || sk.Class != wantKey.Class ||
		sk.ContainerID != wantKey.ContainerID || sk.ContainerName != wantKey.ContainerName ||
		sk.CreatedBy != wantKey.CreatedBy || sk.CreatedByType != wantKey.CreatedByType ||
		sk.OwnerID != wantKey.OwnerID || sk.OwnerType != wantKey.OwnerType ||
		sk.Status != wantKey.Status || sk.Disabled != wantKey.Disabled ||
		!sk.CreatedAt.Equal(wantKey.CreatedAt) || sk.LastUsedAt == nil || !sk.LastUsedAt.Equal(*wantKey.LastUsedAt) ||
		sk.LastUsedSource != wantKey.LastUsedSource || sk.ExpiresAt == nil || !sk.ExpiresAt.Equal(*wantKey.ExpiresAt) ||
		sk.SpendLimitUSD == nil || *sk.SpendLimitUSD != *wantKey.SpendLimitUSD ||
		sk.LimitReset != wantKey.LimitReset || sk.LimitHasBYOK != wantKey.LimitHasBYOK ||
		!slices.Equal(sk.Tags, wantKey.Tags) || !slices.Equal(sk.Findings, wantKey.Findings) {
		t.Errorf("saved key mismatch:\n got: %+v\nwant: %+v", sk, wantKey)
	}
	sp := saved.Principals[0]
	if sp.ID != "user-EXAMPLE" || sp.Email != "person@example.com" || sp.Name != "Example Person" {
		t.Errorf("saved principal mismatch: %+v", sp)
	}
}

func TestSnapshotCarryForwardRules(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	lastUsed := now.AddDate(0, 0, -4)
	cred := secrets.New("sk-EXAMPLE-SECRET")

	t.Run("carry forward then overwrite when provider reports fresh use", func(t *testing.T) {
		dir := t.TempDir()
		r1 := testReport(now, func(r *model.Report) {
			r.Keys[0].LastUsedAt = &lastUsed
			r.Keys[0].LastUsedSource = model.LastUsedDirect
		})
		if _, err := snapshot(context.Background(), dir, &r1, cred, check); err != nil {
			t.Fatal(err)
		}

		r2 := testReport(now.Add(24*time.Hour), func(r *model.Report) {
			r.Keys[0].LastUsedAt = nil
			r.Keys[0].LastUsedSource = model.LastUsedUnavailable
		})
		diff2, err := snapshot(context.Background(), dir, &r2, cred, check)
		if err != nil {
			t.Fatal(err)
		}
		if r2.Keys[0].LastUsedAt == nil || !r2.Keys[0].LastUsedAt.Equal(lastUsed) ||
			r2.Keys[0].LastUsedSource != model.LastUsedCarriedForward {
			t.Fatalf("r2 carry-forward failed: %+v", r2.Keys[0].Key)
		}
		if len(diff2.Changed) != 0 {
			t.Errorf("carry-forward reported changes: %+v", diff2.Changed)
		}

		// Still nil on run 3: stays carried forward.
		r3 := testReport(now.Add(48*time.Hour), func(r *model.Report) {
			r.Keys[0].LastUsedAt = nil
			r.Keys[0].LastUsedSource = model.LastUsedUnavailable
		})
		if _, err := snapshot(context.Background(), dir, &r3, cred, check); err != nil {
			t.Fatal(err)
		}
		if r3.Keys[0].LastUsedAt == nil || !r3.Keys[0].LastUsedAt.Equal(lastUsed) ||
			r3.Keys[0].LastUsedSource != model.LastUsedCarriedForward {
			t.Fatalf("r3 carry-forward failed: %+v", r3.Keys[0].Key)
		}

		// Provider returns a new timestamp: overwrites carried-forward value.
		fresh := now.Add(72 * time.Hour)
		r4 := testReport(fresh, func(r *model.Report) {
			r.Keys[0].LastUsedAt = &fresh
			r.Keys[0].LastUsedSource = model.LastUsedDirect
		})
		diff4, err := snapshot(context.Background(), dir, &r4, cred, check)
		if err != nil {
			t.Fatal(err)
		}
		if r4.Keys[0].LastUsedAt == nil || !r4.Keys[0].LastUsedAt.Equal(fresh) ||
			r4.Keys[0].LastUsedSource != model.LastUsedDirect {
			t.Errorf("fresh timestamp did not overwrite: %+v", r4.Keys[0].Key)
		}
		if len(diff4.Changed) != 0 {
			t.Errorf("last_used_at update reported changes: %+v", diff4.Changed)
		}
	})

	t.Run("never carry across different organizations", func(t *testing.T) {
		dir := t.TempDir()
		r1 := testReport(now)
		if _, err := snapshot(context.Background(), dir, &r1, cred, check); err != nil {
			t.Fatal(err)
		}
		r2 := testReport(now.Add(24*time.Hour), func(r *model.Report) {
			r.OrgID = "org_OTHER"
			r.Keys[0].OrgID = "org_OTHER"
			r.Keys[0].LastUsedAt = nil
			r.Keys[0].LastUsedSource = model.LastUsedUnavailable
		})
		if _, err := snapshot(context.Background(), dir, &r2, cred, check); err == nil {
			t.Fatal("expected org mismatch error")
		}
		if r2.Keys[0].LastUsedAt != nil || r2.Keys[0].LastUsedSource != model.LastUsedUnavailable {
			t.Errorf("carried forward across organizations: %+v", r2.Keys[0].Key)
		}
	})

	t.Run("never carry across partial snapshots", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			prevPartial bool
			currPartial bool
		}{
			{name: "previous partial", prevPartial: true, currPartial: false},
			{name: "current partial", prevPartial: false, currPartial: true},
			{name: "both partial", prevPartial: true, currPartial: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				r1 := testReport(now, func(r *model.Report) {
					r.Coverage.Partial = tc.prevPartial
					r.Keys[0].LastUsedAt = &lastUsed
					r.Keys[0].LastUsedSource = model.LastUsedDirect
				})
				if _, err := snapshot(context.Background(), dir, &r1, cred, check); err != nil {
					t.Fatal(err)
				}
				r2 := testReport(now.Add(24*time.Hour), func(r *model.Report) {
					r.Coverage.Partial = tc.currPartial
					r.Keys[0].LastUsedAt = nil
					r.Keys[0].LastUsedSource = model.LastUsedUnavailable
				})
				if _, err := snapshot(context.Background(), dir, &r2, cred, check); err != nil {
					t.Fatal(err)
				}
				if r2.Keys[0].LastUsedAt != nil || r2.Keys[0].LastUsedSource != model.LastUsedUnavailable {
					t.Errorf("carried forward across partial snapshot: %+v", r2.Keys[0].Key)
				}
			})
		}
	})

	t.Run("never carry across disjoint orgless workspaces", func(t *testing.T) {
		dir := t.TempDir()
		r1 := testReport(now, func(r *model.Report) {
			r.Provider, r.Target, r.OrgID = "openrouter", "openrouter", ""
			r.Coverage.WorkspaceIDs = []string{"ws_A"}
			r.Keys[0].OrgID = ""
			r.Keys[0].LastUsedAt = &lastUsed
		})
		if _, err := snapshot(context.Background(), dir, &r1, cred, check); err != nil {
			t.Fatal(err)
		}
		r2 := testReport(now.Add(24*time.Hour), func(r *model.Report) {
			r.Provider, r.Target, r.OrgID = "openrouter", "openrouter", ""
			r.Coverage.WorkspaceIDs = []string{"ws_B"}
			r.Keys[0].OrgID = ""
			r.Keys[0].LastUsedAt = nil
			r.Keys[0].LastUsedSource = model.LastUsedUnavailable
		})
		diff, err := snapshot(context.Background(), dir, &r2, cred, check)
		if err != nil {
			t.Fatal(err)
		}
		if diff.Status != model.SnapshotSkipped {
			t.Errorf("status = %q, want skipped", diff.Status)
		}
		if r2.Keys[0].LastUsedAt != nil || r2.Keys[0].LastUsedSource != model.LastUsedUnavailable {
			t.Errorf("carried forward across disjoint workspaces: %+v", r2.Keys[0].Key)
		}
	})
}

func TestSnapshotV1CompatibilityAndNonDiffedFields(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cred := secrets.New("sk-EXAMPLE-SECRET")

	t.Run("v1 orgless openrouter snapshot diffs with zero false changes", func(t *testing.T) {
		dir := t.TempDir()
		snapDir := filepath.Join(dir, "snapshots", "openrouter", "openrouter")
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		v1 := `{
  "version": 1,
  "generated_at": "2026-11-01T00:00:00Z",
  "partial": false,
  "workspace_ids": ["proj_EXAMPLE"],
  "keys": [{
    "key_id": "key_EXAMPLE",
    "name": "example-key",
    "container_id": "proj_EXAMPLE",
    "disabled": false,
    "expires_at": "2027-06-01T00:00:00Z",
    "spend_limit_usd": 50,
    "limit_reset": "monthly",
    "limit_includes_byok": true
  }]
}`
		if err := os.WriteFile(filepath.Join(snapDir, "20261101T000000.000000000Z-v1.snapshot.json"), []byte(v1), 0o600); err != nil {
			t.Fatal(err)
		}
		r := testReport(now, func(r *model.Report) {
			r.Provider, r.Target, r.OrgID = "openrouter", "openrouter", ""
			r.Keys[0].Provider, r.Keys[0].Target, r.Keys[0].OrgID = "openrouter", "openrouter", ""
		})
		diff, err := snapshot(context.Background(), dir, &r, cred, check)
		if err != nil {
			t.Fatal(err)
		}
		if diff.Status != model.SnapshotCompared || len(diff.Changed) != 0 || len(diff.New) != 0 || len(diff.Vanished) != 0 {
			t.Errorf("unexpected diff against v1 orgless snapshot: %+v", diff)
		}
	})

	t.Run("v1 org-scoped snapshot diffs with zero false changes", func(t *testing.T) {
		dir := t.TempDir()
		snapDir := filepath.Join(dir, "snapshots", "openai", "openai")
		if err := os.MkdirAll(snapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		v1 := `{
  "version": 1,
  "org_id": "org_EXAMPLE",
  "generated_at": "2026-11-01T00:00:00Z",
  "partial": false,
  "workspace_ids": ["proj_EXAMPLE"],
  "keys": [{
    "key_id": "key_EXAMPLE",
    "name": "example-key",
    "container_id": "proj_EXAMPLE",
    "disabled": false,
    "expires_at": "2027-06-01T00:00:00Z",
    "spend_limit_usd": 50,
    "limit_reset": "monthly",
    "limit_includes_byok": true,
    "status": "active",
    "owner_id": "user-EXAMPLE"
  }]
}`
		if err := os.WriteFile(filepath.Join(snapDir, "20261101T000000.000000000Z-v1.snapshot.json"), []byte(v1), 0o600); err != nil {
			t.Fatal(err)
		}
		r := testReport(now)
		diff, err := snapshot(context.Background(), dir, &r, cred, check)
		if err != nil {
			t.Fatal(err)
		}
		if diff.Status != model.SnapshotCompared || len(diff.Changed) != 0 || len(diff.New) != 0 || len(diff.Vanished) != 0 {
			t.Errorf("unexpected diff against v1 org snapshot: %+v", diff)
		}
	})

	t.Run("changing non-diffed fields reports no changes", func(t *testing.T) {
		dir := t.TempDir()
		r1 := testReport(now)
		if _, err := snapshot(context.Background(), dir, &r1, cred, check); err != nil {
			t.Fatal(err)
		}
		newerUse := now.Add(12 * time.Hour)
		r2 := testReport(now.Add(24*time.Hour), func(r *model.Report) {
			r.Keys[0].LastUsedAt = &newerUse
			r.Keys[0].LastUsedSource = model.LastUsedInferred
			r.Keys[0].ContainerName = "renamed-container"
			r.Keys[0].Hint = "sk-proj-***OTHER"
			r.Keys[0].Tags = []string{"team=other"}
			r.Keys[0].Findings = []model.Finding{{Check: CheckOld, Severity: model.Low, Detail: "changed finding"}}
			r.Principals[0].Name = "Renamed Person"
		})
		diff, err := snapshot(context.Background(), dir, &r2, cred, check)
		if err != nil {
			t.Fatal(err)
		}
		if len(diff.Changed) != 0 {
			t.Errorf("non-diffed field changes reported: %+v", diff.Changed)
		}
	})
}

func TestSnapshotSecretContainment(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const secret = "sk-EXAMPLE-SECRET"
	cred := secrets.New(secret)

	rejectCases := []struct {
		name   string
		mutate func(*model.Report)
	}{
		{"org_id", func(r *model.Report) { r.OrgID = secret }},
		{"key_hint", func(r *model.Report) { r.Keys[0].Hint = secret }},
		{"key_class", func(r *model.Report) { r.Keys[0].Class = secret }},
		{"created_by", func(r *model.Report) { r.Keys[0].CreatedBy = secret }},
		{"created_by_type", func(r *model.Report) { r.Keys[0].CreatedByType = secret }},
		{"owner_type", func(r *model.Report) { r.Keys[0].OwnerType = secret }},
		{"last_used_source", func(r *model.Report) { r.Keys[0].LastUsedSource = secret }},
		{"finding_check", func(r *model.Report) { r.Keys[0].Findings[0].Check = secret }},
		{"principal_id", func(r *model.Report) { r.Principals[0].ID = secret }},
		{"principal_role", func(r *model.Report) { r.Principals[0].Role = secret }},
		{"principal_container_id", func(r *model.Report) { r.Principals[0].ContainerID = secret }},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			r := testReport(now, tc.mutate)
			if _, err := captureSnapshot(r, cred); err == nil {
				t.Errorf("expected error for secret in %s", tc.name)
			}
		})
	}

	r := testReport(now, func(r *model.Report) {
		r.Keys[0].Name = "key " + secret
		r.Keys[0].ContainerName = "ws " + secret
		r.Keys[0].LimitReset = "reset " + secret
		r.Keys[0].Tags = []string{"tag=" + secret}
		r.Keys[0].Findings[0].Detail = "detail " + secret
		r.Principals[0].Name = "Person " + secret
		r.Principals[0].Email = secret + "@example.com"
	})
	snap, err := captureSnapshot(r, cred)
	if err != nil {
		t.Fatal(err)
	}
	k := snap.Keys[0]
	p := snap.Principals[0]
	for name, val := range map[string]string{
		"key.Name":          k.Name,
		"key.ContainerName": k.ContainerName,
		"key.LimitReset":    k.LimitReset,
		"key.Tags[0]":       k.Tags[0],
		"key.Finding":       k.Findings[0].Detail,
		"principal.Name":    p.Name,
		"principal.Email":   p.Email,
	} {
		if containsSecret(val, secret) || val == "" {
			t.Errorf("%s not redacted: %q", name, val)
		}
	}
}

// A restored last_used_at must be what the findings are judged on: the first
// audit sees no last use and would call the key stale.
func TestSnapshotCarryForwardReauditsFindings(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	lastUsed := now.AddDate(0, 0, -4)
	th := model.Thresholds{StaleDays: 30, MaxAgeDays: 90, ExpiryDays: 14}
	cred := secrets.New("sk-EXAMPLE-SECRET")
	dir := t.TempDir()

	r1 := testReport(now, func(r *model.Report) {
		r.Thresholds = th
		r.Keys[0].LastUsedAt = &lastUsed
		r.Keys[0].LastUsedSource = model.LastUsedDirect
	})
	if _, err := snapshot(context.Background(), dir, &r1, cred, check); err != nil {
		t.Fatal(err)
	}

	at := now.Add(10 * 24 * time.Hour)
	r2 := testReport(at, func(r *model.Report) {
		r.Thresholds = th
		r.Keys[0].LastUsedAt = nil
		r.Keys[0].LastUsedSource = model.LastUsedUnavailable
	})
	r2.Keys = audit([]model.Key{r2.Keys[0].Key}, check, th, at)
	if !hasCheck(r2.Keys[0].Findings, CheckStale) {
		t.Fatalf("setup: expected a stale finding before carry-forward: %+v", r2.Keys[0].Findings)
	}
	if _, err := snapshot(context.Background(), dir, &r2, cred, check); err != nil {
		t.Fatal(err)
	}
	if r2.Keys[0].LastUsedSource != model.LastUsedCarriedForward {
		t.Fatalf("not carried forward: %+v", r2.Keys[0].Key)
	}
	if hasCheck(r2.Keys[0].Findings, CheckStale) {
		t.Errorf("report keeps a stale finding after carry-forward: %+v", r2.Keys[0].Findings)
	}

	saved, err := store.OpenSnapshots(dir, r2.Provider, r2.Target)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := saved.Latest()
	if err != nil {
		t.Fatal(err)
	}
	if hasCheck(latest.Keys[0].Findings, CheckStale) {
		t.Errorf("snapshot keeps a stale finding after carry-forward: %+v", latest.Keys[0].Findings)
	}
}

func hasCheck(findings []model.Finding, name string) bool {
	return slices.ContainsFunc(findings, func(f model.Finding) bool { return f.Check == name })
}
