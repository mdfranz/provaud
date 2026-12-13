package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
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
	env := map[string]string{
		"ANTHROPIC_ADMIN_KEY": testanthropic.Key,
		"ANTHROPIC_API_KEY":   "sk-ant-api03-EXAMPLE",
		"XDG_STATE_HOME":      stateHome,
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), append([]string{"audit", "anthropic"}, args...), Env{
		Getenv: func(k string) string { return env[k] }, Stdout: &out, Stderr: &errOut,
		App: app.Options{
			Now: func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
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
	first := runAnthropic(t, s, stateHome, "--json")
	if first.code != 0 || readReport(t, first).Changes.Status != model.SnapshotNoBaseline {
		t.Fatalf("first run: %d %s", first.code, first.errOut)
	}

	s.Keys = []map[string]any{
		exampleKey("key_EXAMPLE_A", "example-a", "inactive", map[string]any{
			"scope": map[string]any{"type": "workspace", "workspace_id": "wrkspc_OTHER"},
		}),
		exampleKey("key_EXAMPLE_C", "example-c", "active", nil),
	}
	second := runAnthropic(t, s, stateHome, "--json")
	diff := readReport(t, second).Changes
	// No workspace overlaps the baseline, which must not skip the comparison.
	if diff.Status != model.SnapshotCompared || len(diff.New) != 1 || len(diff.Vanished) != 1 || len(diff.Changed) != 1 ||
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
	other := runAnthropic(t, s, stateHome)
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
