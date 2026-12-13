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
		"key_EXAMPLE_OLD":  {"no-expiry", "old", "duplicate-name"},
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
		if k.LastUsedSource != model.LastUsedUnavailable || k.LastUsedAt != nil || k.UsageUSD != nil {
			t.Errorf("%s reports data the API does not have: %+v", k.ID, k)
		}
		if k.ID == "key_EXAMPLE_OLD" && (k.OwnerID != "svac_EXAMPLE" || k.OwnerType != "service_account" || k.ContainerID != "") {
			t.Errorf("organization-scoped key: %+v", k)
		}
	}
	if p := report.Posture; p == nil || p.AuditLogEnabled == nil || *p.AuditLogEnabled || p.CredentialReadOnly ||
		len(p.Findings) != 2 || p.Findings[0].Check != app.PostureComplianceOff {
		t.Errorf("posture: %+v", report.Posture)
	}
	if strings.Contains(r.out, "stale_days") || strings.Contains(r.out, testanthropic.Key) {
		t.Error("output has a stale threshold or the credential")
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
	for _, want := range []string{"Anthropic key audit: 1 keys", "compliance-api-unknown", "admin-key-writable", "last use is unavailable"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
	for _, unwanted := range []string{"LIMIT", "USAGE", "LAST USED", testanthropic.Key} {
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
	if r := runAnthropic(t, s, t.TempDir(), "--stale-days", "5"); r.code != 2 {
		t.Errorf("--stale-days: %d", r.code)
	}
}
