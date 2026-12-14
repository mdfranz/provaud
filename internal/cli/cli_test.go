package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
	"github.com/mdfranz/provaud/internal/testrouter"
)

type result struct {
	code             int
	out, errOut, log string
}

func run(t *testing.T, s *testrouter.Server, key string, flags ...string) result {
	t.Helper()
	return runWithState(t, s, key, t.TempDir(), flags...)
}

func runWithState(t *testing.T, s *testrouter.Server, key, stateHome string, flags ...string) result {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "state", "provaud.log")
	vars := map[string]string{
		"OPENROUTER_MANAGEMENT_KEY": key, "PROVAUD_LOG_PATH": logPath, "PROVAUD_LOG_LEVEL": "debug",
		"XDG_STATE_HOME": stateHome,
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), append([]string{"audit", "openrouter"}, flags...), Env{
		Getenv: func(k string) string { return vars[k] },
		Stdout: &out, Stderr: &errOut,
		App: app.Options{
			OpenRouter: openrouter.Options{BaseURL: s.URL},
			Now:        func() time.Time { return time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC) },
		},
	})
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("log mode %v", info.Mode())
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{out.String(), errOut.String(), string(log)} {
		if strings.Contains(text, testrouter.Key) || strings.Contains(text, "Bearer") {
			t.Errorf("credential in output: %s", text)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(log)), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec["run_id"] == nil {
			t.Errorf("log line without JSON or run_id: %s", line)
		}
	}
	return result{code, out.String(), errOut.String(), string(log)}
}

func TestAllWorkspaces(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a", "ws-b"}
	s.Keys["ws-a"] = []string{"k1", "k2"}
	s.Keys["ws-b"] = []string{"k3"}
	r := run(t, s, testrouter.Key)
	if r.code != 0 || !strings.Contains(r.out, "3 keys, 3 flagged") || !strings.Contains(r.out, "WORKSPACE") {
		t.Fatalf("%+v", r)
	}
	for _, want := range []string{`"path":"/keys"`, `"status_code":200`, `"target":"openrouter"`, `"outcome":"ok"`} {
		if !strings.Contains(r.log, want) {
			t.Errorf("log lacks %s", want)
		}
	}
}

func TestWorkspaceScopedKey(t *testing.T) {
	s := testrouter.New(t)
	s.WorkspaceScoped = true
	s.Keys[""] = []string{"k1"}
	r := run(t, s, testrouter.Key)
	if r.code != 0 || !strings.Contains(r.out, "1 keys") || !strings.Contains(r.out, "PARTIAL COVERAGE") {
		t.Fatalf("%+v", r)
	}
	for _, req := range s.Requests() {
		if strings.Contains(req, "workspace_id=") {
			t.Errorf("unexpected workspace_id: %s", req)
		}
	}
}

func TestFailures(t *testing.T) {
	denied := []testrouter.Failure{{Status: 403, Message: "no grant"}}
	for name, setup := range map[string]func(*testrouter.Server){
		"keys denied":               func(s *testrouter.Server) { s.Workspaces = []string{"ws-a"}; s.Failures["/keys"] = denied },
		"keys denied after partial": func(s *testrouter.Server) { s.WorkspaceScoped = true; s.Failures["/keys"] = denied },
		"workspaces unauthorized": func(s *testrouter.Server) {
			s.Failures["/workspaces"] = []testrouter.Failure{{Status: 401, Message: "bad key"}}
		},
		"no workspaces": func(*testrouter.Server) {},
	} {
		t.Run(name, func(t *testing.T) {
			s := testrouter.New(t)
			setup(s)
			r := run(t, s, testrouter.Key)
			if r.code != 1 || r.out != "" || r.errOut == "" || !strings.Contains(r.log, `"outcome":"error"`) {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestMissingKey(t *testing.T) {
	s := testrouter.New(t)
	r := run(t, s, "")
	if r.code != 1 || !strings.Contains(r.errOut, "OPENROUTER_MANAGEMENT_KEY is not set") || len(s.Requests()) != 0 {
		t.Fatalf("%+v", r)
	}
}

func reportServer(t *testing.T) *testrouter.Server {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"good", "bad"}
	s.Fields = map[string]map[string]any{"good": {
		"created_at": "2026-02-20T00:00:00Z", "last_used_at": "2026-02-28T00:00:00Z",
		"expires_at": "2026-06-01T00:00:00Z", "limit": 10.0, "limit_reset": "monthly", "usage": 1.5,
	}}
	return s
}

func TestTextReport(t *testing.T) {
	r := run(t, reportServer(t), testrouter.Key)
	lines := strings.Split(r.out, "\n")
	if r.code != 0 || !strings.Contains(r.out, "2 keys, 1 flagged (stale >30d, old >90d, expiring <=14d)") {
		t.Fatalf("%+v", r)
	}
	// Worst first: the flagged key precedes the healthy one.
	if !strings.HasPrefix(lines[3], "HIGH  bad ") || !strings.HasPrefix(lines[4], "ok    good ") {
		t.Errorf("rows:\n%s", r.out)
	}
	for _, want := range []string{"$10.00 monthly", "$1.50", "2026-06-01", "no-limit", "can spend without a cap", "management keys are not listed", "no audit log"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
}

func TestJSONReportAndThresholds(t *testing.T) {
	r := run(t, reportServer(t), testrouter.Key, "--json", "--stale-days=0", "--max-age-days", "5")
	var got model.Report
	if err := json.Unmarshal([]byte(r.out), &got); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	if got.Thresholds != (model.Thresholds{StaleDays: 0, MaxAgeDays: 5, ExpiryDays: 14}) || len(got.Keys) != 2 || len(got.Coverage.Gaps) != 2 {
		t.Fatalf("report: %+v", got)
	}
	good := got.Keys[1]
	var checks []string
	for _, f := range good.Findings {
		checks = append(checks, f.Check)
	}
	if good.Name != "good" || good.ContainerName != "name of ws-a" || strings.Join(checks, " ") != "stale old" {
		t.Errorf("good: %+v", good)
	}
}

// A zero-spend key older than use tracking may have been used until the end of
// 2025, so it is not stale until the threshold has passed since then.
func TestKeyOlderThanUseTracking(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"early"}
	s.Fields = map[string]map[string]any{"early": {"created_at": "2025-11-01T00:00:00Z"}}
	// The test clock is 59 days after the start of 2026.
	r := run(t, s, testrouter.Key, "--stale-days=60")
	if strings.Contains(r.out, "stale  ") || strings.Contains(r.out, "stale,") || !strings.Contains(r.out, "none since 2026") {
		t.Errorf("flagged too early:\n%s", r.out)
	}
	r = run(t, s, testrouter.Key, "--stale-days=58", "--json")
	if !strings.Contains(r.out, `"no use recorded since 2026"`) || !strings.Contains(r.out, `"last_used_source": "unavailable"`) {
		t.Errorf("not flagged:\n%s", r.out)
	}
}

// The healthy fixture key expires 92 days after the test clock.
func TestExpiryFlag(t *testing.T) {
	if r := run(t, reportServer(t), testrouter.Key, "--expiry-days=92"); !strings.Contains(r.out, "expires soon") {
		t.Errorf("not flagged:\n%s", r.out)
	}
	if r := run(t, reportServer(t), testrouter.Key, "--expiry-days=91"); strings.Contains(r.out, "expires soon") {
		t.Errorf("flagged:\n%s", r.out)
	}
}

func TestNoKeys(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	if r := run(t, s, testrouter.Key, "--json"); !strings.Contains(r.out, `"keys": []`) {
		t.Errorf("%+v", r)
	}
	if r := run(t, s, testrouter.Key); !strings.Contains(r.out, "0 keys, 0 flagged") || strings.Contains(r.out, "RISK") {
		t.Errorf("%+v", r)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{}, {"audit", "doubleword"}, {"audit", "openrouter", "extra"},
		{"audit", "openrouter", "--stale-days=-1"}, {"audit", "openrouter", "--nope"},
		{"audit", "openrouter", "--state-dir", "/tmp/x"},
	} {
		var out, errOut bytes.Buffer
		if code := Run(context.Background(), args, Env{Stdout: &out, Stderr: &errOut}); code != 2 || errOut.Len() == 0 {
			t.Errorf("%v: code %d, %q", args, code, errOut.String())
		}
	}
	for _, args := range [][]string{{"--help"}, {"audit", "openrouter", "-h"}} {
		var out bytes.Buffer
		if code := Run(context.Background(), args, Env{Stdout: &out}); code != 0 || !strings.Contains(out.String(), "--stale-days") || !strings.Contains(out.String(), "--usage-lookback-days") || !strings.Contains(out.String(), "--state") {
			t.Errorf("%v: code %d, %q", args, code, out.String())
		}
	}
}

func TestWorkspaceMembersAndSettings(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"k1", "k2"}
	s.Fields = map[string]map[string]any{"k1": {"creator_user_id": "user-a"}, "k2": {"creator_user_id": "user-a"}}
	s.Members = map[string][]testrouter.Member{"ws-a": {{UserID: "user-a", Role: "admin"}, {UserID: "user-b", Role: "member"}}}
	s.Settings = map[string]map[string]any{"ws-a": {"is_observability_io_logging_enabled": true}}
	r := run(t, s, testrouter.Key, "--json")
	var got model.Report
	if err := json.Unmarshal([]byte(r.out), &got); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	if len(got.Principals) != 2 || got.Principals[0].ID != "user-a" || got.Principals[0].Role != "admin" ||
		got.Principals[0].KeyCount == nil || *got.Principals[0].KeyCount != 2 ||
		got.Principals[1].KeyCount == nil || *got.Principals[1].KeyCount != 0 {
		t.Errorf("principals: %+v", got.Principals)
	}
	if len(got.Containers) != 1 || got.Containers[0].Settings["io_logging_enabled"] != true || got.Containers[0].Settings["has_default_guardrail"] {
		t.Errorf("containers: %+v", got.Containers)
	}
	var budget bool
	for _, f := range got.OrgFindings {
		budget = budget || f.Check == "no-budget"
	}
	if !budget {
		t.Errorf("no no-budget finding: %+v", got.OrgFindings)
	}
	text := run(t, s, testrouter.Key)
	if !strings.Contains(text.out, "Workspace members:") || !strings.Contains(text.out, "user-a") {
		t.Errorf("text report lacks members:\n%s", text.out)
	}
}

func TestBudgetSetMeansNoFinding(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"k1"}
	s.Budgets = map[string]int{"ws-a": 1}
	r := run(t, s, testrouter.Key, "--json")
	var got model.Report
	if err := json.Unmarshal([]byte(r.out), &got); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	if len(got.OrgFindings) != 0 {
		t.Errorf("findings: %+v", got.OrgFindings)
	}
}

// A workspace-scoped key that cannot read these endpoints still gets a report,
// with each refusal stated as a gap.
func TestWorkspaceEndpointsRefused(t *testing.T) {
	s := testrouter.New(t)
	s.WorkspaceScoped = true
	s.Keys[""] = []string{"k1"}
	s.Forbidden = map[string]bool{"/workspaces/ws-default": true, "/workspaces/ws-default/members": true, "/workspaces/ws-default/budgets": true}
	r := run(t, s, testrouter.Key, "--json")
	var got model.Report
	if err := json.Unmarshal([]byte(r.out), &got); r.code != 0 || err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	gaps := strings.Join(got.Coverage.Gaps, "|")
	for _, want := range []string{"workspace settings are unavailable", "workspace members are unavailable", "workspace budgets are unavailable"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("gaps lack %q: %s", want, gaps)
		}
	}
	if len(got.Principals) != 0 || len(got.OrgFindings) != 0 {
		t.Errorf("unexpected data: %+v %+v", got.Principals, got.OrgFindings)
	}
}

func TestExcessWorkspaceAdmins(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"k1"}
	s.Budgets = map[string]int{"ws-a": 1}
	for _, u := range []string{"u1", "u2", "u3", "u4"} {
		s.Members["ws-a"] = append(s.Members["ws-a"], testrouter.Member{UserID: u, Role: "admin"})
	}
	r := run(t, s, testrouter.Key, "--json")
	var got model.Report
	if err := json.Unmarshal([]byte(r.out), &got); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	if len(got.OrgFindings) != 1 || got.OrgFindings[0].Check != "excess-admins" {
		t.Errorf("findings: %+v", got.OrgFindings)
	}
}

func TestKeyCreatorShownAndOrphaned(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a", "ws-b"}
	s.Keys["ws-a"] = []string{"k1", "k2"}
	s.Keys["ws-b"] = []string{"k3"}
	s.Fields = map[string]map[string]any{
		"k1": {"creator_user_id": "user-a"},
		"k2": {"creator_user_id": "user-gone"},
		"k3": {"creator_user_id": "user-a"},
	}
	s.Members["ws-a"] = []testrouter.Member{{UserID: "user-a", Role: "member"}}
	s.OrgMembers = nil // a workspace-scoped key
	// ws-b's members are refused, so its keys cannot be judged.
	s.Forbidden = map[string]bool{"/workspaces/ws-b/members": true}
	r := run(t, s, testrouter.Key, "--json")
	var got model.Report
	if err := json.Unmarshal([]byte(r.out), &got); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	orphaned := map[string]bool{}
	for _, k := range got.Keys {
		for _, f := range k.Findings {
			if f.Check == "orphaned" {
				orphaned[k.Name] = true
			}
		}
	}
	if len(orphaned) != 1 || !orphaned["k2"] {
		t.Errorf("orphaned keys: %v", orphaned)
	}
	text := run(t, s, testrouter.Key)
	if !strings.Contains(text.out, "OWNER") || !strings.Contains(text.out, "user-gone") {
		t.Errorf("text report lacks owner:\n%s", text.out)
	}
}

func TestOrgMembersNameKeyOwners(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"k1", "k2"}
	s.Fields = map[string]map[string]any{"k1": {"creator_user_id": "user-a"}, "k2": {"creator_user_id": "user-b"}}
	s.Members["ws-a"] = []testrouter.Member{{UserID: "user-a", Role: "admin"}}
	// user-b is in the organization but not an explicit workspace member.
	s.OrgMembers = []testrouter.OrgMember{
		{ID: "user-a", Email: "a@example.com", FirstName: "Example", LastName: "Person"},
		{ID: "user-b", Email: "b@example.com"},
	}
	r := run(t, s, testrouter.Key, "--json")
	var got model.Report
	if err := json.Unmarshal([]byte(r.out), &got); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	if len(got.Principals) != 1 || got.Principals[0].Email != "a@example.com" || got.Principals[0].Name != "Example Person" {
		t.Errorf("principals: %+v", got.Principals)
	}
	for _, k := range got.Keys {
		for _, f := range k.Findings {
			if f.Check == "orphaned" {
				t.Errorf("%s flagged orphaned", k.Name)
			}
		}
	}
	text := run(t, s, testrouter.Key)
	if !strings.Contains(text.out, "a@example.com") {
		t.Errorf("text report lacks email:\n%s", text.out)
	}
}

// A workspace-scoped key whose keys carry no workspace ID still counts them,
// even when only the member list names the workspace.
func TestKeysWithoutWorkspaceID(t *testing.T) {
	for _, settingsRefused := range []bool{false, true} {
		s := testrouter.New(t)
		s.WorkspaceScoped, s.NoKeyWorkspaceID = true, true
		s.Keys[""] = []string{"k1"}
		s.Fields = map[string]map[string]any{"k1": {"creator_user_id": "user-a"}}
		s.Members["ws-default"] = []testrouter.Member{{UserID: "user-a", Role: "member"}}
		if settingsRefused {
			s.Forbidden = map[string]bool{"/workspaces/default": true}
		}
		r := run(t, s, testrouter.Key, "--json")
		var got model.Report
		if err := json.Unmarshal([]byte(r.out), &got); err != nil {
			t.Fatalf("%v: %+v", err, r)
		}
		if len(got.Principals) != 1 || got.Principals[0].ContainerID != "ws-default" ||
			got.Principals[0].KeyCount == nil || *got.Principals[0].KeyCount != 1 || got.Keys[0].ContainerID != "ws-default" {
			t.Errorf("settings refused %v: %+v %+v", settingsRefused, got.Principals, got.Keys)
		}
	}
}

func TestNoKeysStillReadsDefaultWorkspace(t *testing.T) {
	s := testrouter.New(t)
	s.WorkspaceScoped = true
	s.Settings = map[string]map[string]any{"ws-default": {"default_guardrail_id": "guardrail-EXAMPLE"}}
	r := run(t, s, testrouter.Key, "--json")
	var got model.Report
	if err := json.Unmarshal([]byte(r.out), &got); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	if len(got.Containers) != 1 || got.Containers[0].ID != "ws-default" || !got.Containers[0].Settings["has_default_guardrail"] {
		t.Errorf("containers: %+v", got.Containers)
	}
}
