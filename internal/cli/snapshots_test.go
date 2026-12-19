package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/store"
	"github.com/mdfranz/provaud/internal/testopenai"
	"github.com/mdfranz/provaud/internal/testrouter"
)

func TestSnapshotDiff(t *testing.T) {
	stateHome := t.TempDir()
	stateDir := filepath.Join(stateHome, "provaud")
	baseline := testrouter.New(t)
	baseline.Workspaces = []string{"example-a", "example-b"}
	baseline.Keys["example-a"] = []string{"example-moved", "example-removed", "example-metered"}
	baseline.Fields = map[string]map[string]any{
		"example-moved": {
			"hash": "key_EXAMPLE_MOVED", "label": "example-masked-hint", "expires_at": "2026-02-01T00:00:00Z",
		},
	}
	r := runWithState(t, baseline, testrouter.Key, stateHome, "--state", "--json")
	first := readReport(t, r)
	if first.Changes == nil || first.Changes.Status != model.SnapshotNoBaseline || first.Changes.BaselineAt != nil || first.Changes.Note == "" {
		t.Fatalf("first comparison: %+v", first.Changes)
	}
	files := snapshotFiles(t, stateDir)
	if len(files) != 1 {
		t.Fatalf("first run saved %d snapshots", len(files))
	}
	info, err := os.Stat(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("snapshot mode: %o", info.Mode().Perm())
	}
	body, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte(testrouter.Key)) {
		t.Error("snapshot contains the audit credential")
	}
	if bytes.Contains(body, []byte("usage_usd")) || bytes.Contains(body, []byte("byok_usage_usd")) {
		t.Error("snapshot stores per-key usage or cost")
	}
	if !bytes.Contains(body, []byte("example-masked-hint")) {
		t.Error("snapshot omits redacted key hint")
	}

	current := testrouter.New(t)
	current.Workspaces = []string{"example-a", "example-b"}
	current.Keys["example-a"] = []string{"example-added", "example-metered"}
	current.Keys["example-b"] = []string{"example-moved"}
	current.Fields = map[string]map[string]any{
		"example-moved": {
			"hash": "key_EXAMPLE_MOVED", "name": "example-renamed", "disabled": true, "limit": 5,
			"expires_at": "2026-02-02T00:00:00Z", "limit_reset": "monthly", "include_byok_in_limit": true,
		},
		"example-metered": {"usage": 2, "byok_usage": 1},
	}
	report := readReport(t, runWithState(t, current, testrouter.Key, stateHome, "--state", "--json"))
	diff := report.Changes
	if diff == nil || diff.Status != model.SnapshotCompared || diff.BaselineAt == nil ||
		len(diff.New) != 1 || len(diff.Vanished) != 1 || len(diff.Changed) != 1 {
		t.Fatalf("comparison: %+v", diff)
	}
	change := diff.Changed[0]
	if want := []string{"disabled", "spend_limit_usd", "limit_reset", "limit_includes_byok", "expires_at", "name", "container_id"}; !slices.Equal(change.Fields, want) {
		t.Errorf("changed fields = %v, want %v", change.Fields, want)
	}
	if diff.New[0].Name != "example-added" || diff.Vanished[0].Name != "example-removed" ||
		change.Before.ContainerID != "example-a" || change.After.ContainerID != "example-b" ||
		change.Before.Disabled || !change.After.Disabled {
		t.Errorf("incorrect before and after details: %+v", diff)
	}
	var text bytes.Buffer
	if err := writeText(&text, report); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 new, 1 vanished, 1 changed", "example-renamed", "created and deleted between runs"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("text report lacks %q", want)
		}
	}
	if n := len(snapshotFiles(t, stateDir)); n != 2 {
		t.Errorf("two runs saved %d snapshots", n)
	}
}

func TestSnapshotScopeAndEmptyWorkspace(t *testing.T) {
	stateDir, stateHome := t.TempDir(), t.TempDir()
	flags := []string{"--json", "--state", "--state-dir", stateDir}
	scoped := testrouter.New(t)
	scoped.WorkspaceScoped = true
	scoped.Keys[""] = []string{"example-scoped"}
	scoped.Fields = map[string]map[string]any{"example-scoped": {"workspace_id": "example-a"}}
	first := readReport(t, runWithState(t, scoped, testrouter.Key, stateHome, flags...))
	if !first.Coverage.Partial || !slices.Equal(first.Coverage.WorkspaceIDs, []string{"example-a"}) {
		t.Fatalf("workspace-scoped coverage: %+v", first.Coverage)
	}
	org := testrouter.New(t)
	org.Workspaces = []string{"example-a"}
	diff := readReport(t, runWithState(t, org, testrouter.Key, stateHome, flags...)).Changes
	if diff.Status != model.SnapshotSkipped || !strings.Contains(diff.Reason, "coverage changed") || len(diff.Vanished) != 0 {
		t.Fatalf("scope change: %+v", diff)
	}
	other := testrouter.New(t)
	other.Workspaces = []string{"example-b"}
	other.Keys["example-b"] = []string{"example-other"}
	diff = readReport(t, runWithState(t, other, testrouter.Key, stateHome, flags...)).Changes
	if diff.Status != model.SnapshotSkipped || !strings.Contains(diff.Reason, "no workspace IDs overlap") || len(diff.New) != 0 {
		t.Fatalf("workspace mismatch: %+v", diff)
	}
	empty := testrouter.New(t)
	empty.Workspaces = []string{"example-b"}
	diff = readReport(t, runWithState(t, empty, testrouter.Key, stateHome, flags...)).Changes
	if diff.Status != model.SnapshotCompared || len(diff.Vanished) != 1 || diff.Vanished[0].Name != "example-other" {
		t.Fatalf("empty workspace: %+v", diff)
	}
	if n := len(snapshotFiles(t, stateDir)); n != 4 {
		t.Errorf("four successful runs saved %d snapshots", n)
	}
	if n := len(snapshotFiles(t, filepath.Join(stateHome, "provaud"))); n != 0 {
		t.Errorf("state directory override left %d files in the default location", n)
	}
}

func TestIncompleteCollectionDoesNotSaveSnapshot(t *testing.T) {
	stateHome := t.TempDir()
	baseline := testrouter.New(t)
	baseline.Workspaces = []string{"example-a"}
	baseline.Keys["example-a"] = []string{"example-key"}
	r := runWithState(t, baseline, testrouter.Key, stateHome, "--state")
	if r.code != 0 || !strings.Contains(r.out, "No previous snapshot") {
		t.Fatalf("first run: %+v", r)
	}
	for _, endpoint := range []string{"/workspaces", "/keys"} {
		incomplete := testrouter.New(t)
		incomplete.Workspaces = []string{"example-a", "example-b"}
		incomplete.Keys["example-a"] = []string{"example-key"}
		responses := []testrouter.Failure{{Status: 200, Body: `{"data":[{"id":"example-a"}],"total_count":2}`}}
		if endpoint == "/keys" {
			page := testrouter.Failure{Status: 200, Body: `{"data":[{"hash":"key_EXAMPLE"}]}`}
			responses = []testrouter.Failure{page, page, {Status: 200, Body: `{"data":[]}`}}
		}
		incomplete.Failures[endpoint] = append(responses, testrouter.Failure{Status: 403, Message: "permission changed"})
		r := runWithState(t, incomplete, testrouter.Key, stateHome, "--state", "--json")
		if r.code != 1 || r.out != "" || !strings.Contains(r.errOut, "permission changed") {
			t.Fatalf("incomplete collection on %s: %+v", endpoint, r)
		}
		if n := len(snapshotFiles(t, filepath.Join(stateHome, "provaud"))); n != 1 {
			t.Errorf("failed run saved a snapshot: found %d files", n)
		}
	}
}

func readReport(t *testing.T, r result) model.Report {
	t.Helper()
	var report model.Report
	if r.code != 0 || json.Unmarshal([]byte(r.out), &report) != nil {
		t.Fatalf("expected a JSON report: %+v", r)
	}
	return report
}

func snapshotFiles(t *testing.T, stateDir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(stateDir, "snapshots", "openrouter", "openrouter", "*.snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestOpenAIDeletedKeyCarryForward(t *testing.T) {
	stateHome := t.TempDir()
	stateDir := filepath.Join(stateHome, "provaud")
	lastUsed := openAINow.AddDate(0, 0, -5).UTC()
	s := testopenai.New(t)
	s.Projects = []map[string]any{
		{"id": "proj_EXAMPLE_A", "name": "example-a", "status": "active"},
	}
	s.Users = []map[string]any{
		{"id": "user-EXAMPLE", "name": "Example Person", "email": "person@example.com", "role": "owner"},
	}
	s.ProjectKeys["proj_EXAMPLE_A"] = []map[string]any{
		projectKey("key_EXAMPLE_1", map[string]any{
			"last_used_at": lastUsed.Unix(),
			"expires_at":   nil,
		}),
	}

	first := readReport(t, runOpenAI(t, s, stateHome, testopenai.Key, "--state", "--json"))
	if first.Changes == nil || first.Changes.Status != model.SnapshotNoBaseline {
		t.Fatalf("first changes: %+v", first.Changes)
	}

	history, err := store.OpenSnapshots(stateDir, "openai", "openai")
	if err != nil {
		t.Fatal(err)
	}
	snap1, err := history.Latest()
	if err != nil || snap1 == nil {
		t.Fatalf("load first snapshot: %v %+v", err, snap1)
	}
	files, err := filepath.Glob(filepath.Join(stateDir, "snapshots", "openai", "openai", "*.snapshot.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("openai snapshot files: %v, %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{testopenai.Key, "usage_usd", "byok_usage_usd"} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Errorf("openai snapshot contains %q", forbidden)
		}
	}
	if snap1.Version != 2 || len(snap1.Keys) != 1 || len(snap1.Principals) != 1 {
		t.Fatalf("first snapshot metadata: %+v", snap1)
	}
	sk := snap1.Keys[0]
	if sk.Hint != "sk-proj-***EXAMPLE" || sk.Class != "inference" || sk.ContainerName != "example-a" ||
		sk.OwnerID != "user-EXAMPLE" || sk.OwnerType != "user" || sk.CreatedAt.IsZero() ||
		sk.LastUsedAt == nil || !sk.LastUsedAt.Equal(lastUsed) || sk.LastUsedSource != model.LastUsedDirect ||
		len(sk.Findings) == 0 {
		t.Errorf("first snapshot key incomplete: %+v", sk)
	}
	if snap1.Principals[0].Email != "person@example.com" || snap1.Principals[0].Name != "Example Person" {
		t.Errorf("first snapshot principal: %+v", snap1.Principals[0])
	}

	// OpenAI drops last_used_at once a key is deleted.
	s.ProjectKeys["proj_EXAMPLE_A"] = []map[string]any{
		projectKey("key_EXAMPLE_1", map[string]any{
			"status":       "inactive",
			"deleted_at":   openAINow.AddDate(0, 0, -1).Unix(),
			"last_used_at": nil,
			"expires_at":   nil,
		}),
	}
	second := readReport(t, runOpenAI(t, s, stateHome, testopenai.Key, "--state", "--json"))
	if len(second.Keys) != 1 {
		t.Fatalf("second report keys: %d", len(second.Keys))
	}
	gotKey := second.Keys[0]
	if gotKey.LastUsedAt == nil || !gotKey.LastUsedAt.Equal(lastUsed) || gotKey.LastUsedSource != model.LastUsedCarriedForward {
		t.Errorf("report key did not carry forward last_used_at: %+v", gotKey.Key)
	}
	if second.Changes == nil || second.Changes.Status != model.SnapshotCompared || len(second.Changes.Changed) != 1 ||
		!slices.Equal(second.Changes.Changed[0].Fields, []string{"status", "disabled"}) {
		t.Errorf("second diff = %+v, want only [status disabled]", second.Changes)
	}
	snap2, err := history.Latest()
	if err != nil || snap2 == nil {
		t.Fatalf("load second snapshot: %v", err)
	}
	if snap2.Keys[0].LastUsedAt == nil || !snap2.Keys[0].LastUsedAt.Equal(lastUsed) ||
		snap2.Keys[0].LastUsedSource != model.LastUsedCarriedForward {
		t.Errorf("second snapshot did not persist carried-forward last_used_at: %+v", snap2.Keys[0])
	}

	// Third run keeps the carried-forward value and reports no changes.
	third := readReport(t, runOpenAI(t, s, stateHome, testopenai.Key, "--state", "--json"))
	if third.Keys[0].LastUsedAt == nil || !third.Keys[0].LastUsedAt.Equal(lastUsed) ||
		third.Keys[0].LastUsedSource != model.LastUsedCarriedForward {
		t.Errorf("third report key lost carried-forward last_used_at: %+v", third.Keys[0].Key)
	}
	if third.Changes == nil || len(third.Changes.Changed) != 0 || len(third.Changes.New) != 0 || len(third.Changes.Vanished) != 0 {
		t.Errorf("third diff unexpected: %+v", third.Changes)
	}
}
