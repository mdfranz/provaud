package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
	"github.com/mdfranz/provaud/internal/store"
	"github.com/mdfranz/provaud/internal/testanthropic"
	"github.com/mdfranz/provaud/internal/testrouter"
)

func TestStateDBOpenRouterAndPROVAUD_DB(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"example-key"}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "provaud.log")
	dbPath := filepath.Join(tmp, "custom", "audit.db")
	vars := map[string]string{
		"OPENROUTER_MANAGEMENT_KEY": testrouter.Key,
		"PROVAUD_LOG_PATH":          logPath,
		"PROVAUD_DB":                dbPath,
		"XDG_STATE_HOME":            filepath.Join(tmp, "xdg"),
	}

	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"audit", "openrouter", "--state", "--json"}, Env{
		Getenv: func(k string) string { return vars[k] },
		Stdout: &out,
		Stderr: &errOut,
		App: app.Options{
			OpenRouter: openrouter.Options{BaseURL: s.URL},
			Now:        func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) },
		},
	})
	if code != 0 {
		t.Fatalf("Run exit %d: %s", code, errOut.String())
	}

	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("db mode = %o, want 0600", perm)
	}

	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var logRec struct {
		RunID string `json:"run_id"`
	}
	firstLine := strings.Split(strings.TrimSpace(string(logBytes)), "\n")[0]
	if err := json.Unmarshal([]byte(firstLine), &logRec); err != nil || logRec.RunID == "" {
		t.Fatalf("missing run_id in log: %s", firstLine)
	}

	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	runs, err := st.Runs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].RunID != logRec.RunID || runs[0].Outcome != "ok" || runs[0].Version == "" || runs[0].FinishedAt == nil {
		t.Fatalf("unexpected runs: %+v (log run_id=%q)", runs, logRec.RunID)
	}

	reqs, err := st.Requests(context.Background(), logRec.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if len(reqs) < 2 {
		t.Fatalf("expected at least 2 request rows, got %d: %+v", len(reqs), reqs)
	}
	for _, r := range reqs {
		if r.Target != "openrouter" || r.Provider != "openrouter" || r.StatusCode != http.StatusOK || r.ResponseBytes <= 0 || r.Attempt != 1 {
			t.Errorf("unexpected request row: %+v", r)
		}
	}

	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDB, []byte(testrouter.Key)) || bytes.Contains(rawDB, []byte("Bearer")) {
		t.Error("credential found in raw SQLite database bytes")
	}
}

func TestStateDBAnthropicOrgIDAndFailure(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	s := testanthropic.New(t)
	s.Keys = []map[string]any{exampleKey("key_EXAMPLE_A", "example-a", "active", nil)}

	envMap := map[string]string{
		"ANTHROPIC_ADMIN_KEY": testanthropic.Key,
		"XDG_STATE_HOME":      t.TempDir(),
	}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"audit", "anthropic", "--state", "--state-dir", stateDir, "--json"}, Env{
		Getenv: func(k string) string { return envMap[k] },
		Stdout: &out,
		Stderr: &errOut,
		App: app.Options{
			Now: func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) },
			Anthropic: anthropic.Options{
				BaseURL: s.URL,
				Sleep:   func(context.Context, time.Duration) error { return nil },
			},
		},
	})
	if code != 0 {
		t.Fatalf("success run exit %d: %s", code, errOut.String())
	}

	// Second run fails with 401 on /v1/organizations/api_keys.
	s.Fail["/v1/organizations/api_keys"] = []int{http.StatusUnauthorized}
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{"audit", "anthropic", "--state", "--state-dir", stateDir}, Env{
		Getenv: func(k string) string { return envMap[k] },
		Stdout: &out,
		Stderr: &errOut,
		App: app.Options{
			Now: func() time.Time { return time.Date(2026, 12, 13, 12, 1, 0, 0, time.UTC) },
			Anthropic: anthropic.Options{
				BaseURL: s.URL,
				Sleep:   func(context.Context, time.Duration) error { return nil },
			},
		},
	})
	if code != 1 {
		t.Fatalf("failure run exit %d, want 1", code)
	}

	dbPath := filepath.Join(stateDir, "provaud.db")
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	runs, err := st.Runs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0].Outcome != "ok" || runs[1].Outcome != "error" {
		t.Fatalf("unexpected runs: %+v", runs)
	}

	okReqs, err := st.Requests(context.Background(), runs[0].RunID)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]int{}
	for _, r := range okReqs {
		paths[r.Path]++
	}
	// The 90-day usage and cost history takes three spans each.
	want := map[string]int{
		"/v1/organizations/me":                                    1,
		"/v1/organizations/compliance_settings":                   1,
		"/v1/organizations/api_keys":                              1,
		"/v1/organizations/workspaces":                            2,
		"/v1/organizations/users":                                 1,
		"/v1/organizations/invites":                               1,
		"/v1/organizations/rate_limits":                           1,
		"/v1/organizations/workspaces/wrkspc_EXAMPLE/rate_limits": 1,
		"/v1/organizations/workspaces/wrkspc_DEFAULT/rate_limits": 1,
		"/v1/organizations/analytics/usage":                       3,
		"/v1/organizations/analytics/cost":                        3,
	}
	if !maps.Equal(paths, want) {
		t.Fatalf("first run requests by path = %v, want %v", paths, want)
	}
	for _, r := range okReqs {
		if r.OrgID != "org_EXAMPLE" {
			t.Errorf("first run request %s org_id = %q, want org_EXAMPLE", r.Path, r.OrgID)
		}
	}

	errReqs, err := st.Requests(context.Background(), runs[1].RunID)
	if err != nil {
		t.Fatal(err)
	}
	var saw401 bool
	for _, r := range errReqs {
		if r.StatusCode == http.StatusUnauthorized && r.ErrorCode == "http_401" {
			saw401 = true
		}
	}
	if !saw401 {
		t.Errorf("failed run requests missing 401 attempt: %+v", errReqs)
	}
}

func TestNoStateByDefault(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"example-key"}

	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "logs", "provaud.log")
	dbPath := filepath.Join(tmp, "custom", "audit.db")
	xdgState := filepath.Join(tmp, "xdg")
	vars := map[string]string{
		"OPENROUTER_MANAGEMENT_KEY": testrouter.Key,
		"PROVAUD_LOG_PATH":          logPath,
		"PROVAUD_DB":                dbPath,
		"XDG_STATE_HOME":            xdgState,
	}

	run := func(args ...string) result {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), args, Env{
			Getenv: func(k string) string { return vars[k] },
			Stdout: &out,
			Stderr: &errOut,
			App: app.Options{
				OpenRouter: openrouter.Options{BaseURL: s.URL},
				Now:        func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) },
			},
		})
		return result{code: code, out: out.String(), errOut: errOut.String()}
	}

	textAudit := run("audit", "openrouter")
	if textAudit.code != 0 || !strings.Contains(textAudit.out, "Snapshot changes: not checked (pass --state to save and compare snapshots)") {
		t.Fatalf("text audit: %+v", textAudit)
	}

	jsonAudit := run("audit", "openrouter", "--json")
	if jsonAudit.code != 0 || strings.Contains(jsonAudit.out, `"changes"`) {
		t.Fatalf("json audit should omit changes: %+v", jsonAudit)
	}

	if listRes := run("list", "openrouter", "keys"); listRes.code != 0 {
		t.Fatalf("list: %+v", listRes)
	}
	if getRes := run("get", "openrouter", "key", "example-key"); getRes.code != 0 {
		t.Fatalf("get: %+v", getRes)
	}

	// Neither PROVAUD_DB nor default state DB/snapshots should be created.
	for _, path := range []string{
		dbPath,
		filepath.Join(xdgState, "provaud", "provaud.db"),
		filepath.Join(xdgState, "provaud", "snapshots"),
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expected %s to not exist without --state (err=%v)", path, err)
		}
	}

	// Log file is not state and must still be written.
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n"); len(lines) < 4 || !bytes.Contains(logBytes, []byte("run_id")) {
		t.Errorf("unexpected log contents: %s", string(logBytes))
	}
}

func TestStateDirRequiresState(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"example-key"}
	stateDir := t.TempDir()
	vars := map[string]string{
		"OPENROUTER_MANAGEMENT_KEY": testrouter.Key,
		"XDG_STATE_HOME":            t.TempDir(),
	}

	for _, args := range [][]string{
		{"audit", "openrouter", "--state-dir", stateDir},
		{"list", "openrouter", "keys", "--state-dir", stateDir},
		{"get", "openrouter", "key", "example-key", "--state-dir", stateDir},
	} {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), args, Env{
			Getenv: func(k string) string { return vars[k] },
			Stdout: &out,
			Stderr: &errOut,
			App:    app.Options{OpenRouter: openrouter.Options{BaseURL: s.URL}},
		})
		if code != 2 || !strings.Contains(errOut.String(), "--state") || out.Len() != 0 {
			t.Errorf("%v: code=%d out=%q err=%q", args, code, out.String(), errOut.String())
		}
	}
	if reqs := s.Requests(); len(reqs) != 0 {
		t.Errorf("bad usage made provider requests: %v", reqs)
	}
}

func TestInventoryWithStateRecordsDBOnly(t *testing.T) {
	s := testrouter.New(t)
	s.Workspaces = []string{"ws-a"}
	s.Keys["ws-a"] = []string{"example-key"}

	stateDir := t.TempDir()
	vars := map[string]string{
		"OPENROUTER_MANAGEMENT_KEY": testrouter.Key,
		"PROVAUD_LOG_PATH":          filepath.Join(t.TempDir(), "provaud.log"),
		"XDG_STATE_HOME":            t.TempDir(),
	}
	run := func(args ...string) result {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), args, Env{
			Getenv: func(k string) string { return vars[k] },
			Stdout: &out,
			Stderr: &errOut,
			App: app.Options{
				OpenRouter: openrouter.Options{BaseURL: s.URL},
				Now:        func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) },
			},
		})
		return result{code: code, out: out.String(), errOut: errOut.String()}
	}

	if r := run("list", "openrouter", "keys", "--state", "--state-dir", stateDir); r.code != 0 {
		t.Fatalf("list: %+v", r)
	}
	if r := run("get", "openrouter", "key", "example-key", "--state", "--state-dir", stateDir); r.code != 0 {
		t.Fatalf("get: %+v", r)
	}

	if _, err := os.Stat(filepath.Join(stateDir, "snapshots")); !os.IsNotExist(err) {
		t.Errorf("list/get with --state should not create snapshots (err=%v)", err)
	}

	st, err := store.OpenSQLite(filepath.Join(stateDir, "provaud.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	runs, err := st.Runs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 2 || runs[0].Outcome != "ok" || runs[1].Outcome != "ok" {
		t.Fatalf("unexpected runs: %+v", runs)
	}
	for _, runRec := range runs {
		reqs, err := st.Requests(context.Background(), runRec.RunID)
		if err != nil {
			t.Fatal(err)
		}
		if len(reqs) < 2 {
			t.Errorf("run %s recorded %d requests, want >= 2", runRec.RunID, len(reqs))
		}
	}
}
