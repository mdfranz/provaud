package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
	"github.com/mdfranz/provaud/internal/testanthropic"
)

func runAnthropic(t *testing.T, s *testanthropic.Server, stateHome string, args ...string) result {
	t.Helper()
	return runAnthropicAt(t, s, stateHome, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), args...)
}

func runAnthropicAt(t *testing.T, s *testanthropic.Server, stateHome string, now time.Time, args ...string) result {
	t.Helper()
	env := map[string]string{
		"ANTHROPIC_ADMIN_KEY": testanthropic.Key,
		"ANTHROPIC_API_KEY":   "sk-ant-api03-EXAMPLE",
		"XDG_STATE_HOME":      stateHome,
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), append([]string{"audit", "anthropic"}, args...), Env{
		Getenv: func(k string) string { return env[k] }, Stdout: &out, Stderr: &errOut,
		App: app.Options{
			Now: func() time.Time { return now },
			Anthropic: anthropic.Options{
				BaseURL: s.URL, Sleep: func(context.Context, time.Duration) error { return nil },
			},
		},
	})
	return result{code: code, out: out.String(), errOut: errOut.String()}
}

func exampleKey(id, name, status string, fields map[string]any) map[string]any {
	k := map[string]any{
		"id": id, "name": name, "status": status, "created_at": "2026-11-20T00:00:00Z",
		"expires_at": "2027-06-01T00:00:00Z", "partial_key_hint": "example-hint",
		"principal": nil, "created_by": map[string]any{"type": "user", "id": "user_EXAMPLE"},
		"scope": map[string]any{"type": "workspace", "workspace_id": "wrkspc_EXAMPLE"},
	}
	for f, v := range fields {
		k[f] = v
	}
	return k
}

func checksByName(r model.Report) map[string][]string {
	got := map[string][]string{}
	for _, k := range r.Keys {
		checks := []string{}
		for _, f := range k.Findings {
			checks = append(checks, f.Check)
		}
		got[k.ID] = checks
	}
	return got
}

func TestAnthropicAudit(t *testing.T) {
	s := testanthropic.New(t)
	s.Compliance = "disabled"
	s.Keys = []map[string]any{
		exampleKey("key_EXAMPLE_OK", "example-ok", "active", nil),
		exampleKey("key_EXAMPLE_OLD", "example-dup", "active", map[string]any{
			"created_at": "2026-01-01T00:00:00Z", "expires_at": nil,
			"principal": map[string]any{"type": "service_account_actor", "service_account_id": "svac_EXAMPLE"},
			"scope":     map[string]any{"type": "organization"},
		}),
		exampleKey("key_EXAMPLE_OFF", "example-dup", "inactive", map[string]any{"created_by": nil}),
		exampleKey("key_EXAMPLE_GONE", "example-ok", "archived", map[string]any{"expires_at": nil}),
		exampleKey("key_EXAMPLE_PAST", "example-past", "active", map[string]any{"expires_at": "2026-11-30T00:00:00Z"}),
		exampleKey("key_EXAMPLE_SOON", "example-soon", "active", map[string]any{"expires_at": "2026-12-08T00:00:00Z"}),
	}
	stateHome := t.TempDir()
	r := runAnthropic(t, s, stateHome, "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.errOut)
	}
	report := readReport(t, r)
	if report.OrgID != "org_EXAMPLE" || report.Keys[0].OrgID != "org_EXAMPLE" {
		t.Errorf("org id: %q", report.OrgID)
	}
	want := map[string][]string{
		"key_EXAMPLE_OK":   {},
		"key_EXAMPLE_OLD":  {"stale", "no-expiry", "old", "duplicate-name"},
		"key_EXAMPLE_OFF":  {"inactive", "duplicate-name"},
		"key_EXAMPLE_GONE": {},
		"key_EXAMPLE_PAST": {"expired"},
		"key_EXAMPLE_SOON": {"expiring"},
	}
	for id, got := range checksByName(report) {
		if !slices.Equal(got, want[id]) {
			t.Errorf("%s: got %v, want %v", id, got, want[id])
		}
	}
	for _, k := range report.Keys {
		if k.LastUsedSource != model.LastUsedUnavailable || k.LastUsedAt != nil {
			t.Errorf("%s reports a use that no data shows: %+v", k.ID, k)
		}
		if k.ID == "key_EXAMPLE_OLD" && (k.OwnerID != "svac_EXAMPLE" || k.OwnerType != "service_account" || k.ContainerID != "") {
			t.Errorf("organization-scoped key: %+v", k)
		}
	}
	if p := report.Posture; p == nil || p.AuditLogEnabled == nil || *p.AuditLogEnabled || p.CredentialReadOnly ||
		len(p.Findings) != 2 || p.Findings[0].Check != app.PostureComplianceOff {
		t.Errorf("posture: %+v", report.Posture)
	}
	if strings.Contains(r.out, testanthropic.Key) {
		t.Error("output has the credential")
	}

	log, err := os.ReadFile(filepath.Join(stateHome, "provaud", "provaud.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(log, []byte("run_id")) || bytes.Contains(log, []byte(testanthropic.Key)) {
		t.Error("log lacks a run_id or contains the credential")
	}
}

func TestAnthropicDiffAndOrganization(t *testing.T) {
	stateHome := t.TempDir()
	s := testanthropic.New(t)
	s.Keys = []map[string]any{
		exampleKey("key_EXAMPLE_A", "example-a", "active", nil),
		exampleKey("key_EXAMPLE_B", "example-b", "active", nil),
	}
	first := runAnthropic(t, s, stateHome, "--state", "--json")
	if first.code != 0 {
		t.Fatalf("first run: %d %s", first.code, first.errOut)
	}
	if firstReport := readReport(t, first); firstReport.Changes == nil || firstReport.Changes.Status != model.SnapshotNoBaseline {
		t.Fatalf("first changes: %+v", firstReport.Changes)
	}

	s.Keys = []map[string]any{
		exampleKey("key_EXAMPLE_A", "example-a", "inactive", map[string]any{
			"scope": map[string]any{"type": "workspace", "workspace_id": "wrkspc_OTHER"},
		}),
		exampleKey("key_EXAMPLE_C", "example-c", "active", nil),
	}
	second := runAnthropic(t, s, stateHome, "--state", "--json")
	diff := readReport(t, second).Changes
	// No workspace overlaps the baseline, which must not skip the comparison.
	if diff == nil || diff.Status != model.SnapshotCompared || len(diff.New) != 1 || len(diff.Vanished) != 1 || len(diff.Changed) != 1 ||
		!slices.Equal(diff.Changed[0].Fields, []string{"status", "disabled", "container_id"}) {
		t.Fatalf("comparison: %+v", diff)
	}

	history := func() []string {
		files, err := filepath.Glob(filepath.Join(stateHome, "provaud", "snapshots", "anthropic", "anthropic", "*.snapshot.json"))
		if err != nil {
			t.Fatal(err)
		}
		return files
	}
	before := history()
	if len(before) != 2 {
		t.Fatalf("expected two saved snapshots, got %d", len(before))
	}
	s.OrgID = "org_OTHER"
	other := runAnthropic(t, s, stateHome, "--state")
	if other.code != 1 || !strings.Contains(other.errOut, "different organization") || other.out != "" {
		t.Errorf("other organization: %d %q", other.code, other.errOut)
	}
	if after := history(); !slices.Equal(after, before) {
		t.Errorf("snapshots went from %d to %d", len(before), len(after))
	}
}

func TestAnthropicTextAndFailures(t *testing.T) {
	s := testanthropic.New(t)
	s.Keys = []map[string]any{exampleKey("key_EXAMPLE", "example", "active", nil)}
	s.Fail["/v1/organizations/compliance_settings"] = []int{http.StatusForbidden}
	r := runAnthropic(t, s, t.TempDir())
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.errOut)
	}
	for _, want := range []string{"Anthropic key audit: 1 keys", "compliance-api-unknown", "admin-key-writable", "LAST USED", "COST 90d"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	for _, unwanted := range []string{"LIMIT", "USAGE", testanthropic.Key} {
		if strings.Contains(r.out, unwanted) {
			t.Errorf("output has %q", unwanted)
		}
	}
	var report model.Report
	_ = json.Unmarshal([]byte(runAnthropic(t, s, t.TempDir(), "--json").out), &report)
	if report.Posture == nil || report.Posture.AuditLogEnabled == nil || !*report.Posture.AuditLogEnabled {
		t.Errorf("enabled posture: %+v", report.Posture)
	}

	s.Fail["/v1/organizations/api_keys"] = []int{http.StatusForbidden}
	if r := runAnthropic(t, s, t.TempDir()); r.code != 1 || r.out != "" {
		t.Errorf("failed listing: %d %q", r.code, r.out)
	}
}

// idleKeys are all 2026-01-01 keys, so any without recent use is stale.
func idleKeys(ids ...string) []map[string]any {
	var keys []map[string]any
	for _, id := range ids {
		keys = append(keys, exampleKey(id, id, "active", map[string]any{"created_at": "2026-01-01T00:00:00Z"}))
	}
	return keys
}

func staleKeys(r model.Report) []string {
	var ids []string
	for id, checks := range checksByName(r) {
		if slices.Contains(checks, "stale") {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func auditJSON(t *testing.T, s *testanthropic.Server, args ...string) model.Report {
	t.Helper()
	r := runAnthropic(t, s, t.TempDir(), append(args, "--json")...)
	var report model.Report
	if r.code != 0 || json.Unmarshal([]byte(r.out), &report) != nil {
		t.Fatalf("%+v", r)
	}
	return report
}

func TestAnthropicInferredUse(t *testing.T) {
	s := testanthropic.New(t)
	s.PageSize = 2 // several pages per span
	s.Keys = idleKeys("key_EXAMPLE_NEW", "key_EXAMPLE_IDLE", "key_EXAMPLE_NONE")
	// The clock is 2026-12-01, so the 90-day window spans three requests.
	s.Usage = []map[string]any{
		testanthropic.Row("2026-09-05", "key_EXAMPLE_IDLE", "usage", 3),
		testanthropic.Row("2026-10-20", "key_EXAMPLE_IDLE", "usage", 1),
		testanthropic.Row("2026-11-02", "", "usage", 9),
		testanthropic.Row("2026-11-29", "key_EXAMPLE_NEW", "usage", 1),
		testanthropic.Row("2026-12-01", "key_EXAMPLE_NEW", "usage", 1),
	}
	s.Cost = []map[string]any{
		testanthropic.Row("2026-09-05", "key_EXAMPLE_IDLE", "cost", "150.000000"),
		testanthropic.Row("2026-11-29", "key_EXAMPLE_IDLE", "cost", "100.500000"),
	}
	report := auditJSON(t, s)
	if got := staleKeys(report); !slices.Equal(got, []string{"key_EXAMPLE_IDLE", "key_EXAMPLE_NONE"}) {
		t.Errorf("stale: %v", got)
	}
	want := map[string]time.Time{
		// Today's bucket has not ended, so it counts as now.
		"key_EXAMPLE_NEW":  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		"key_EXAMPLE_IDLE": time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC),
	}
	for _, k := range report.Keys {
		at, used := want[k.ID]
		switch {
		case used && (k.LastUsedAt == nil || !k.LastUsedAt.Equal(at) || k.LastUsedSource != model.LastUsedInferred):
			t.Errorf("%s last used: %v %s", k.ID, k.LastUsedAt, k.LastUsedSource)
		case !used && k.LastUsedAt != nil:
			t.Errorf("%s last used: %v", k.ID, k.LastUsedAt)
		}
		if usd := map[string]float64{"key_EXAMPLE_IDLE": 2.505}[k.ID]; k.UsageUSD == nil || *k.UsageUSD != usd {
			t.Errorf("%s cost: %v, want %v", k.ID, k.UsageUSD, usd)
		}
	}
	if w := report.Usage; w == nil || !w.Complete || !w.CostAvailable {
		t.Errorf("window: %+v", w)
	}
	// A longer threshold reaches further back and clears the idle key.
	if got := staleKeys(auditJSON(t, s, "--stale-days", "60")); !slices.Equal(got, []string{"key_EXAMPLE_NONE"}) {
		t.Errorf("stale after 60 days: %v", got)
	}
}

// Without data that covers the idle window, no key may be called stale.
func TestAnthropicUnknownUse(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*testanthropic.Server)
		args   []string
		window bool
	}{
		"no data":         {change: func(s *testanthropic.Server) { s.Refreshed = "" }, window: true},
		"old data":        {change: func(s *testanthropic.Server) { s.Refreshed = "2026-11-01T00:00:00Z" }, window: true},
		"beyond the data": {change: func(*testanthropic.Server) {}, args: []string{"--stale-days", "400"}, window: true},
		"refused": {change: func(s *testanthropic.Server) {
			s.Fail["/v1/organizations/analytics/usage"] = []int{http.StatusForbidden}
		}},
		"no key is named": {change: func(s *testanthropic.Server) {
			s.Usage = []map[string]any{testanthropic.Row("2026-11-02", "", "usage", 9)}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s := testanthropic.New(t)
			s.Keys = idleKeys("key_EXAMPLE")
			tc.change(s)
			report := auditJSON(t, s, tc.args...)
			if got := staleKeys(report); got != nil {
				t.Errorf("stale: %v", got)
			}
			if (report.Usage != nil) != tc.window {
				t.Errorf("window: %+v", report.Usage)
			}
			if gaps := strings.Join(report.Coverage.Gaps, "\n"); !strings.Contains(gaps, "stale") {
				t.Errorf("no gap explains it: %s", gaps)
			}
		})
	}
}

func TestAnthropicWithoutCost(t *testing.T) {
	s := testanthropic.New(t)
	s.Keys = idleKeys("key_EXAMPLE")
	s.Fail["/v1/organizations/analytics/cost"] = []int{http.StatusForbidden}
	r := runAnthropic(t, s, t.TempDir())
	if r.code != 0 || strings.Contains(r.out, "COST") || !strings.Contains(r.out, "none to 2026-") ||
		!strings.Contains(r.out, "cost per key is not available") {
		t.Errorf("%+v", r)
	}
	s.Fail["/v1/organizations/analytics/usage"] = []int{http.StatusBadRequest}
	if r := runAnthropic(t, s, t.TempDir()); r.code != 1 {
		t.Errorf("a rejected request must fail the audit: %+v", r)
	}
}

// The clock is 2026-12-01 00:00 and the data stops 12 hours before it.
func TestAnthropicStaleAsOfCoveredTime(t *testing.T) {
	s := testanthropic.New(t)
	s.Refreshed = "2026-11-30T12:00:00Z"
	s.Keys = idleKeys("key_EXAMPLE_IDLE")
	// Old enough to be stale now, but not as of the data.
	s.Keys = append(s.Keys, exampleKey("key_EXAMPLE_EDGE", "key_EXAMPLE_EDGE", "active",
		map[string]any{"created_at": "2026-10-31T18:00:00Z"}))
	report := auditJSON(t, s)
	if got := staleKeys(report); !slices.Equal(got, []string{"key_EXAMPLE_IDLE"}) {
		t.Errorf("stale: %v", got)
	}
	for _, k := range report.Keys {
		for _, f := range k.Findings {
			if f.Check == "stale" && !strings.Contains(f.Detail, "before "+s.Refreshed) {
				t.Errorf("detail lacks the cutoff: %q", f.Detail)
			}
		}
	}
	if w := report.Usage; w == nil || w.CoveredThrough.Format(time.RFC3339) != s.Refreshed {
		t.Errorf("window: %+v", w)
	}
}

func TestAnthropicPartialCost(t *testing.T) {
	s := testanthropic.New(t)
	s.Refreshed = "2026-11-01T00:00:00Z"
	s.Keys = idleKeys("key_EXAMPLE_SPENT", "key_EXAMPLE_NONE")
	s.Usage = []map[string]any{testanthropic.Row("2026-10-20", "key_EXAMPLE_SPENT", "usage", 1)}
	s.Cost = []map[string]any{testanthropic.Row("2026-10-20", "key_EXAMPLE_SPENT", "cost", "100.000000")}
	report := auditJSON(t, s)
	if report.Usage == nil || report.Usage.CostAvailable {
		t.Errorf("window: %+v", report.Usage)
	}
	for _, k := range report.Keys {
		if k.UsageUSD != nil {
			t.Errorf("%s has a partial cost: %v", k.ID, *k.UsageUSD)
		}
	}
	if r := runAnthropic(t, s, t.TempDir()); strings.Contains(r.out, "COST") {
		t.Errorf("cost column shown:\n%s", r.out)
	}
}

func TestAnthropicOrgGovernanceAndOrphanChecks(t *testing.T) {
	s := testanthropic.New(t)
	s.PageSize = 1
	s.Workspaces = []map[string]any{
		{"id": "wrkspc_PROD", "type": "workspace", "name": "Prod Workspace", "created_at": "2026-01-01T00:00:00Z", "archived_at": nil},
		{"id": "wrkspc_RES", "type": "workspace", "name": "Research Workspace", "created_at": "2026-01-02T00:00:00Z", "archived_at": nil},
	}
	s.DefaultWorkspace = map[string]any{
		"id": "wrkspc_DEFAULT", "type": "workspace", "name": "default", "created_at": "2026-01-01T00:00:00Z", "archived_at": nil,
	}
	s.Users = []map[string]any{
		{"id": "user_ADMIN1", "type": "user", "email": "admin1@example.com", "name": "Admin One", "role": "admin", "added_at": "2026-01-01T00:00:00Z"},
		{"id": "user_ADMIN2", "type": "user", "email": "admin2@example.com", "name": "Admin Two", "role": "admin", "added_at": "2026-01-02T00:00:00Z"},
		{"id": "user_ADMIN3", "type": "user", "email": "admin3@example.com", "name": "Admin Three", "role": "admin", "added_at": "2026-01-03T00:00:00Z"},
		{"id": "user_ADMIN4", "type": "user", "email": "admin4@example.com", "name": "Admin Four", "role": "admin", "added_at": "2026-01-04T00:00:00Z"},
	}
	s.Invites = []map[string]any{
		{"id": "inv_STALE_ADMIN", "type": "invite", "email": "pending@example.com", "role": "admin", "status": "pending", "invited_at": "2026-11-15T00:00:00Z", "expires_at": "2026-12-06T00:00:00Z", "accepted_at": nil},
		{"id": "inv_FRESH", "type": "invite", "email": "fresh@example.com", "role": "developer", "status": "pending", "invited_at": "2026-11-29T00:00:00Z", "expires_at": "2026-12-20T00:00:00Z", "accepted_at": nil},
	}
	s.OrgRateLimits = []map[string]any{
		{"id": "rl_ORG", "type": "rate_limit", "group_type": "tier", "models": []string{"claude-example"}, "limits": []map[string]any{{"type": "requests_per_minute", "value": 500}}},
	}
	s.WorkspaceRateLimits["wrkspc_PROD"] = []map[string]any{
		{"rate_limit_id": "rl_PROD", "workspace_id": "wrkspc_PROD", "type": "workspace_rate_limit", "group_type": "tier", "models": []string{"claude-example"}, "limits": []map[string]any{{"type": "requests_per_minute", "value": 100, "org_limit": 500, "source": map[string]any{"type": "workspace"}}}},
	}
	s.Keys = []map[string]any{
		exampleKey("key_PERSONAL_ORPHAN", "personal-orphan", "active", map[string]any{
			"created_at": "2026-11-25T00:00:00Z",
			"created_by": map[string]any{"type": "user", "id": "user_DEPARTED"},
			"principal":  map[string]any{"type": "user_actor", "user_id": "user_DEPARTED"},
			"scope":      map[string]any{"type": "workspace", "workspace_id": "wrkspc_PROD"},
		}),
		exampleKey("key_WS_ORPHAN_DEFAULT", "ws-orphan-default", "active", map[string]any{
			"created_at": "2026-11-25T00:00:00Z",
			"created_by": map[string]any{"type": "user", "id": "user_DEPARTED"},
			"principal":  nil,
			"scope":      map[string]any{"type": "workspace", "workspace_id": "wrkspc_DEFAULT"},
		}),
		exampleKey("key_SA_ORPHAN", "sa-orphan", "active", map[string]any{
			"created_at": "2026-11-25T00:00:00Z",
			"created_by": map[string]any{"type": "user", "id": "user_DEPARTED"},
			"principal":  map[string]any{"type": "service_account_actor", "service_account_id": "svac_EXAMPLE"},
			"scope":      map[string]any{"type": "workspace", "workspace_id": "wrkspc_RES"},
		}),
	}

	report := auditJSON(t, s)
	if len(report.Containers) != 3 || len(report.Principals) != 4 || len(report.Invites) != 2 || len(report.SpendControls) != 2 {
		t.Fatalf("org inventory counts: containers=%d principals=%d invites=%d controls=%d",
			len(report.Containers), len(report.Principals), len(report.Invites), len(report.SpendControls))
	}
	if !report.Containers[2].IsDefault || report.Containers[0].IsDefault {
		t.Errorf("default workspace flag: %+v", report.Containers)
	}
	gotChecks := checksByName(report)
	if !slices.Equal(gotChecks["key_PERSONAL_ORPHAN"], []string{"orphaned"}) {
		t.Errorf("personal orphan checks: %v", gotChecks["key_PERSONAL_ORPHAN"])
	}
	if !slices.Equal(gotChecks["key_WS_ORPHAN_DEFAULT"], []string{"orphaned", "default-workspace"}) {
		t.Errorf("workspace orphan/default checks: %v", gotChecks["key_WS_ORPHAN_DEFAULT"])
	}
	if !slices.Equal(gotChecks["key_SA_ORPHAN"], []string{"orphaned"}) {
		t.Errorf("service account orphan checks: %v", gotChecks["key_SA_ORPHAN"])
	}
	for _, k := range report.Keys {
		if k.ID == "key_PERSONAL_ORPHAN" && k.ContainerName != "Prod Workspace" {
			t.Errorf("container name = %q, want Prod Workspace", k.ContainerName)
		}
		if k.ID == "key_WS_ORPHAN_DEFAULT" && k.Findings[0].Severity != model.High {
			t.Errorf("workspace orphan severity = %s, want high", k.Findings[0].Severity)
		}
		if k.ID == "key_PERSONAL_ORPHAN" && k.Findings[0].Severity != model.Medium {
			t.Errorf("personal orphan severity = %s, want medium", k.Findings[0].Severity)
		}
	}
	if len(report.OrgFindings) != 2 || report.OrgFindings[0].Check != "excess-admins" || report.OrgFindings[1].Check != "stale-invite" {
		t.Fatalf("org findings: %+v", report.OrgFindings)
	}

	txt := runAnthropic(t, s, t.TempDir())
	if txt.code != 0 {
		t.Fatalf("text exit %d: %s", txt.code, txt.errOut)
	}
	for _, want := range []string{"Prod Workspace", "orphaned", "default-workspace", "Organization findings:", "excess-admins", "stale-invite",
		"Workspaces (3):", "active, default"} {
		if !strings.Contains(txt.out, want) {
			t.Errorf("text output missing %q:\n%s", want, txt.out)
		}
	}
}

func TestAnthropicOrgEndpoints403DegradesToGaps(t *testing.T) {
	s := testanthropic.New(t)
	s.Keys = []map[string]any{exampleKey("key_EXAMPLE", "example", "active", nil)}
	s.Fail["/v1/organizations/workspaces"] = []int{http.StatusForbidden}
	s.Fail["/v1/organizations/users"] = []int{http.StatusForbidden}
	s.Fail["/v1/organizations/invites"] = []int{http.StatusForbidden}
	s.Fail["/v1/organizations/rate_limits"] = []int{http.StatusForbidden}

	report := auditJSON(t, s)
	gaps := strings.Join(report.Coverage.Gaps, "\n")
	for _, want := range []string{
		"workspaces are unavailable",
		"organization users are unavailable",
		"organization invites are unavailable",
		"rate limits are unavailable",
	} {
		if !strings.Contains(gaps, want) {
			t.Errorf("gaps missing %q: %s", want, gaps)
		}
	}
}

type analyticsSpan struct {
	start time.Time
	end   time.Time
}

func analyticsSpans(t *testing.T, requests []string, path string) []analyticsSpan {
	t.Helper()
	var spans []analyticsSpan
	for _, req := range requests {
		_, target, ok := strings.Cut(req, " ")
		if !ok {
			continue
		}
		u, err := url.Parse(target)
		if err != nil {
			t.Fatalf("parse request %q: %v", req, err)
		}
		if u.Path != path {
			continue
		}
		q := u.Query()
		start, err := time.Parse(time.RFC3339, q.Get("starting_at"))
		if err != nil {
			t.Fatalf("parse starting_at in %q: %v", req, err)
		}
		end, err := time.Parse(time.RFC3339, q.Get("ending_at"))
		if err != nil {
			t.Fatalf("parse ending_at in %q: %v", req, err)
		}
		if end.Sub(start) > 31*24*time.Hour || !start.Before(end) {
			t.Errorf("invalid span in %q: %v..%v", req, start, end)
		}
		spans = append(spans, analyticsSpan{start: start, end: end})
	}
	return spans
}

func assertContiguousSpans(t *testing.T, spans []analyticsSpan, wantCount int, wantStart, wantEnd time.Time) {
	t.Helper()
	if len(spans) != wantCount {
		t.Fatalf("got %d spans, want %d: %+v", len(spans), wantCount, spans)
	}
	if !spans[0].start.Equal(wantStart) {
		t.Errorf("first span starts at %v, want %v", spans[0].start, wantStart)
	}
	for i := 1; i < len(spans); i++ {
		if !spans[i].start.Equal(spans[i-1].end) {
			t.Errorf("span %d starts at %v, previous ended at %v", i, spans[i].start, spans[i-1].end)
		}
	}
	if !spans[len(spans)-1].end.Equal(wantEnd) {
		t.Errorf("last span ends at %v, want %v", spans[len(spans)-1].end, wantEnd)
	}
}

func TestAnthropicUsageLookbackLongWindow(t *testing.T) {
	s := testanthropic.New(t)
	s.Keys = idleKeys("key_EXAMPLE_RECENT", "key_EXAMPLE_ANCIENT", "key_EXAMPLE_NONE")
	s.Usage = []map[string]any{
		testanthropic.Row("2026-02-15", "key_EXAMPLE_ANCIENT", "usage", 4),
		testanthropic.Row("2026-11-20", "key_EXAMPLE_RECENT", "usage", 2),
	}
	s.Cost = []map[string]any{
		testanthropic.Row("2026-02-15", "key_EXAMPLE_ANCIENT", "cost", "425.000000"),
	}

	// Default 90-day window cannot see February usage.
	def := auditJSON(t, s)
	if !def.Usage.Start.Equal(time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("default start = %v, want 2026-09-02", def.Usage.Start)
	}
	for _, k := range def.Keys {
		if k.ID == "key_EXAMPLE_ANCIENT" && k.LastUsedAt != nil {
			t.Errorf("default window unexpectedly saw ancient use: %v", k.LastUsedAt)
		}
	}
	if got := staleKeys(def); !slices.Equal(got, []string{"key_EXAMPLE_ANCIENT", "key_EXAMPLE_NONE"}) {
		t.Errorf("default stale = %v", got)
	}

	// Explicit 200-day window splits into 7 spans without changing stale-days.
	before := len(s.Requests())
	mid := auditJSON(t, s, "--usage-lookback-days", "200")
	if !mid.Usage.Start.Equal(time.Date(2026, 5, 15, 0, 0, 0, 0, time.UTC)) || mid.Thresholds.StaleDays != 30 {
		t.Errorf("200-day window: start=%v stale=%d", mid.Usage.Start, mid.Thresholds.StaleDays)
	}
	midReqs := s.Requests()[before:]
	assertContiguousSpans(t, analyticsSpans(t, midReqs, "/v1/organizations/analytics/usage"), 7,
		time.Date(2026, 5, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	assertContiguousSpans(t, analyticsSpans(t, midReqs, "/v1/organizations/analytics/cost"), 7,
		time.Date(2026, 5, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))

	// Max lookback hits the 2026-01-01 floor and recovers February usage and cost
	// while keeping --stale-days at 30.
	before = len(s.Requests())
	maxReport := auditJSON(t, s, "--usage-lookback-days", "max")
	floor := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	if maxReport.Usage == nil || !maxReport.Usage.Start.Equal(floor) || !maxReport.Usage.Complete || !maxReport.Usage.CostAvailable {
		t.Fatalf("max usage window: %+v", maxReport.Usage)
	}
	if maxReport.Thresholds.StaleDays != 30 {
		t.Errorf("stale threshold changed: %d", maxReport.Thresholds.StaleDays)
	}
	maxReqs := s.Requests()[before:]
	assertContiguousSpans(t, analyticsSpans(t, maxReqs, "/v1/organizations/analytics/usage"), 11, floor, end)
	assertContiguousSpans(t, analyticsSpans(t, maxReqs, "/v1/organizations/analytics/cost"), 11, floor, end)

	if got := staleKeys(maxReport); !slices.Equal(got, []string{"key_EXAMPLE_ANCIENT", "key_EXAMPLE_NONE"}) {
		t.Errorf("max lookback stale = %v", got)
	}
	wantLastUsed := time.Date(2026, 2, 16, 0, 0, 0, 0, time.UTC)
	for _, k := range maxReport.Keys {
		switch k.ID {
		case "key_EXAMPLE_ANCIENT":
			if k.LastUsedAt == nil || !k.LastUsedAt.Equal(wantLastUsed) || k.LastUsedSource != model.LastUsedInferred {
				t.Errorf("ancient last used: %v (%s)", k.LastUsedAt, k.LastUsedSource)
			}
			if k.UsageUSD == nil || *k.UsageUSD != 4.25 {
				t.Errorf("ancient cost: %v, want 4.25", k.UsageUSD)
			}
			var staleDetail string
			for _, f := range k.Findings {
				if f.Check == "stale" {
					staleDetail = f.Detail
				}
			}
			if !strings.Contains(staleDetail, "idle ") {
				t.Errorf("ancient stale detail = %q, want idle days", staleDetail)
			}
		case "key_EXAMPLE_NONE":
			if k.LastUsedAt != nil {
				t.Errorf("none last used: %v", k.LastUsedAt)
			}
		}
	}

	txt := runAnthropic(t, s, t.TempDir(), "--usage-lookback-days", "max")
	if txt.code != 0 || !strings.Contains(txt.out, "COST 334d") {
		t.Errorf("text output missing COST 334d: code=%d\n%s", txt.code, txt.out)
	}
}

func TestAnthropicUsageLookback364DayCap(t *testing.T) {
	now := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	wantStart := time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC)
	wantEnd := time.Date(2027, 6, 2, 0, 0, 0, 0, time.UTC)

	for _, arg := range []string{"max", "400"} {
		t.Run(arg, func(t *testing.T) {
			s := testanthropic.New(t)
			s.Refreshed = "2027-06-01T00:00:00Z"
			s.Keys = idleKeys("key_EXAMPLE_IN_CAP", "key_EXAMPLE_BEFORE_CAP")
			s.Usage = []map[string]any{
				testanthropic.Row("2026-05-01", "key_EXAMPLE_BEFORE_CAP", "usage", 1),
				testanthropic.Row("2026-06-10", "key_EXAMPLE_IN_CAP", "usage", 1),
			}
			r := runAnthropicAt(t, s, t.TempDir(), now, "--usage-lookback-days", arg, "--json")
			if r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.errOut)
			}
			report := readReport(t, r)
			if report.Usage == nil || !report.Usage.Start.Equal(wantStart) || !report.Usage.Complete {
				t.Fatalf("usage window = %+v, want start %v", report.Usage, wantStart)
			}
			if report.Thresholds.StaleDays != 30 {
				t.Errorf("stale threshold = %d, want 30", report.Thresholds.StaleDays)
			}
			assertContiguousSpans(t, analyticsSpans(t, s.Requests(), "/v1/organizations/analytics/usage"), 12, wantStart, wantEnd)
			assertContiguousSpans(t, analyticsSpans(t, s.Requests(), "/v1/organizations/analytics/cost"), 12, wantStart, wantEnd)

			wantUsed := time.Date(2026, 6, 11, 0, 0, 0, 0, time.UTC)
			for _, k := range report.Keys {
				switch k.ID {
				case "key_EXAMPLE_IN_CAP":
					if k.LastUsedAt == nil || !k.LastUsedAt.Equal(wantUsed) {
						t.Errorf("in-cap last used = %v, want %v", k.LastUsedAt, wantUsed)
					}
				case "key_EXAMPLE_BEFORE_CAP":
					if k.LastUsedAt != nil {
						t.Errorf("before-cap last used = %v, want nil", k.LastUsedAt)
					}
				}
			}
		})
	}
}

func TestAnthropicUsageLookbackIncompleteCoverage(t *testing.T) {
	s := testanthropic.New(t)
	s.Refreshed = "2026-11-01T00:00:00Z"
	s.Keys = idleKeys("key_EXAMPLE_IDLE")
	report := auditJSON(t, s, "--usage-lookback-days", "max")
	if report.Usage == nil || !report.Usage.Start.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		report.Usage.Complete || report.Usage.CostAvailable {
		t.Fatalf("window = %+v", report.Usage)
	}
	if got := staleKeys(report); got != nil {
		t.Errorf("stale = %v, want none when incomplete", got)
	}
	if report.Keys[0].LastUsedAt != nil {
		t.Errorf("last used = %v, want nil", report.Keys[0].LastUsedAt)
	}
	if gaps := strings.Join(report.Coverage.Gaps, "\n"); !strings.Contains(gaps, "stale") {
		t.Errorf("gaps missing stale explanation: %s", gaps)
	}
	txt := runAnthropic(t, s, t.TempDir(), "--usage-lookback-days", "max")
	if txt.code != 0 || !strings.Contains(txt.out, "unknown") || strings.Contains(txt.out, "none to ") {
		t.Errorf("text output should show unknown when incomplete:\n%s", txt.out)
	}
}

func TestAnthropicUsageLookbackValidation(t *testing.T) {
	badArgs := [][]string{
		{"--usage-lookback-days", "10"},
		{"--usage-lookback-days", "30"},
		{"--stale-days", "60", "--usage-lookback-days", "62"},
		{"--usage-lookback-days", "0"},
		{"--usage-lookback-days", "-1"},
		{"--usage-lookback-days", "abc"},
		{"--usage-lookback-days", "40000"},
	}
	for _, args := range badArgs {
		s := testanthropic.New(t)
		r := runAnthropic(t, s, t.TempDir(), args...)
		if r.code != 2 || len(s.Requests()) != 0 {
			t.Errorf("%v: code=%d reqs=%d err=%q", args, r.code, len(s.Requests()), r.errOut)
		}
	}

	s := testanthropic.New(t)
	s.Keys = idleKeys("key_EXAMPLE")
	exact := auditJSON(t, s, "--stale-days", "30", "--usage-lookback-days", "33")
	if !exact.Usage.Start.Equal(time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("exact min lookback start = %v, want 2026-10-29", exact.Usage.Start)
	}

	// --stale-days 400 with --usage-lookback-days max is accepted; coverage stays honest.
	over := auditJSON(t, s, "--stale-days", "400", "--usage-lookback-days", "max")
	if !over.Usage.Start.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("400/max start = %v, want 2026-01-01", over.Usage.Start)
	}
	if got := staleKeys(over); got != nil {
		t.Errorf("400/max stale = %v, want nil", got)
	}
}
