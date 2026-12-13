package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
	"github.com/mdfranz/provaud/internal/testrouter"
)

type result struct {
	code             int
	out, errOut, log string
}

func run(t *testing.T, s *testrouter.Server, key string) result {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "state", "provaud.log")
	vars := map[string]string{"OPENROUTER_MANAGEMENT_KEY": key, "PROVAUD_LOG_PATH": logPath, "PROVAUD_LOG_LEVEL": "debug"}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"audit", "openrouter"}, Env{
		Getenv: func(k string) string { return vars[k] },
		Stdout: &out, Stderr: &errOut,
		App: app.Options{OpenRouter: openrouter.Options{BaseURL: s.URL}},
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
	if r.code != 0 || r.out != "target: openrouter\nworkspaces: 2\nkeys: 3\n" {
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
	if r.code != 0 || !strings.Contains(r.out, "keys: 1") || !strings.Contains(r.out, "PARTIAL COVERAGE") {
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

func TestUsage(t *testing.T) {
	var errOut bytes.Buffer
	if code := Run(context.Background(), []string{"audit"}, Env{Stderr: &errOut}); code != 2 || errOut.Len() == 0 {
		t.Fatalf("code %d, %q", code, errOut.String())
	}
}
