package cli

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/openai"
	"github.com/mdfranz/provaud/internal/testopenai"
)

var openAINow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func runOpenAI(t *testing.T, s *testopenai.Server, stateHome, key string, args ...string) result {
	t.Helper()
	env := map[string]string{"OPENAI_ADMIN_KEY": key, "OPENAI_API_KEY": testopenai.Key, "XDG_STATE_HOME": stateHome}
	var out, errOut bytes.Buffer
	code := Run(context.Background(), append([]string{"audit", "openai"}, args...), Env{
		Getenv: func(k string) string { return env[k] }, Stdout: &out, Stderr: &errOut,
		App: app.Options{
			Now: func() time.Time { return openAINow },
			OpenAI: openai.Options{
				BaseURL: s.URL, Sleep: func(context.Context, time.Duration) error { return nil },
			},
		},
	})
	return result{code: code, out: out.String(), errOut: errOut.String()}
}

// openAIKey is a recently used key that expires far in the future.
func openAIKey(id, redacted string, fields map[string]any) map[string]any {
	k := map[string]any{
		"id": id, "name": id, "redacted_value": redacted, "status": "active",
		"created_at":   openAINow.AddDate(0, 0, -10).Unix(),
		"last_used_at": openAINow.AddDate(0, 0, -1).Unix(),
		"expires_at":   openAINow.AddDate(0, 6, 0).Unix(),
	}
	for f, v := range fields {
		k[f] = v
	}
	return k
}

func projectKey(id string, fields map[string]any) map[string]any {
	k := openAIKey(id, "sk-proj-***EXAMPLE", map[string]any{
		"owner": map[string]any{"type": "user", "user": map[string]any{"id": "user-EXAMPLE"}},
	})
	for f, v := range fields {
		k[f] = v
	}
	return k
}

func adminKey(id string, fields map[string]any) map[string]any {
	k := openAIKey(id, "sk-admin***EXAMPLE", map[string]any{
		"owner": map[string]any{"type": "user", "id": "user-EXAMPLE"},
	})
	delete(k, "status")
	for f, v := range fields {
		k[f] = v
	}
	return k
}

func exampleOpenAI(t *testing.T) *testopenai.Server {
	t.Helper()
	s := testopenai.New(t)
	s.PageSize = 2
	old := openAINow.AddDate(-1, 0, 0).Unix()
	s.Projects = []map[string]any{
		{"id": "proj_EXAMPLE_A", "name": "example-a", "status": "active"},
		{"id": "proj_EXAMPLE_B", "name": "example-b", "status": "archived"},
	}
	s.ProjectKeys["proj_EXAMPLE_A"] = []map[string]any{
		projectKey("key_EXAMPLE_OK", nil),
		projectKey("key_EXAMPLE_IDLE", map[string]any{"created_at": old, "last_used_at": old, "expires_at": nil}),
		projectKey("key_EXAMPLE_UNUSED", map[string]any{"last_used_at": nil}),
		projectKey("key_EXAMPLE_OFF", map[string]any{"status": "inactive"}),
		projectKey("key_EXAMPLE_PAST", map[string]any{"status": "inactive", "expires_at": openAINow.Unix()}),
	}
	s.ProjectKeys["proj_EXAMPLE_B"] = []map[string]any{
		projectKey("key_EXAMPLE_GONE", map[string]any{"status": "inactive", "deleted_at": old, "expires_at": nil}),
	}
	s.AdminKeys = []map[string]any{
		adminKey("key_EXAMPLE_ADMIN_1", nil),
		adminKey("key_EXAMPLE_ADMIN_2", nil),
		// The real endpoint mixes project keys into this list.
		openAIKey("key_EXAMPLE_OK", "sk-proj-***EXAMPLE", nil),
		adminKey("key_EXAMPLE_ADMIN_PAST", map[string]any{"expires_at": openAINow.Unix()}),
	}
	return s
}

func TestOpenAIAudit(t *testing.T) {
	s := exampleOpenAI(t)
	r := runOpenAI(t, s, t.TempDir(), testopenai.Key, "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.errOut)
	}
	report := readReport(t, r)
	want := map[string][]string{
		"key_EXAMPLE_OK":         {},
		"key_EXAMPLE_IDLE":       {"stale", "no-expiry", "old"},
		"key_EXAMPLE_UNUSED":     {},
		"key_EXAMPLE_OFF":        {"inactive"},
		"key_EXAMPLE_PAST":       {"expired"},
		"key_EXAMPLE_GONE":       {},
		"key_EXAMPLE_ADMIN_1":    {},
		"key_EXAMPLE_ADMIN_2":    {},
		"key_EXAMPLE_ADMIN_PAST": {"expired"},
	}
	got := checksByName(report)
	if len(report.Keys) != len(want) {
		t.Errorf("%d keys, want %d", len(report.Keys), len(want))
	}
	for id, checks := range want {
		if !slices.Equal(got[id], checks) {
			t.Errorf("%s: got %v, want %v", id, got[id], checks)
		}
	}
	for _, k := range report.Keys {
		class := "inference"
		if strings.Contains(k.ID, "ADMIN") {
			class = "admin"
		}
		if k.Class != class || k.OrgID != "org-EXAMPLE" || k.OwnerID != "user-EXAMPLE" || k.OwnerType != "user" {
			t.Errorf("%s: %+v", k.ID, k.Key)
		}
		if k.ID == "key_EXAMPLE_GONE" && k.Status != model.StatusDeleted {
			t.Errorf("deleted key status %q", k.Status)
		}
	}
	if report.OrgID != "org-EXAMPLE" || !slices.Equal(report.Coverage.WorkspaceIDs, []string{"proj_EXAMPLE_A", "proj_EXAMPLE_B"}) ||
		report.Changes.Status != model.SnapshotNoBaseline || report.Posture == nil {
		t.Errorf("report: %+v", report)
	}
	if strings.Contains(r.out, testopenai.Key) {
		t.Error("output has the credential")
	}
}

func TestOpenAIExcessAdminAndUnplacedKeys(t *testing.T) {
	s := testopenai.New(t)
	s.AdminKeys = []map[string]any{
		adminKey("key_EXAMPLE_1", nil), adminKey("key_EXAMPLE_2", nil), adminKey("key_EXAMPLE_3", nil),
		openAIKey("key_EXAMPLE_LOOSE", "sk-proj-***EXAMPLE", nil),
	}
	report := readReport(t, runOpenAI(t, s, t.TempDir(), testopenai.Key, "--json"))
	got := checksByName(report)
	for _, id := range []string{"key_EXAMPLE_1", "key_EXAMPLE_2", "key_EXAMPLE_3"} {
		if !slices.Equal(got[id], []string{"excess-admin"}) {
			t.Errorf("%s: %v", id, got[id])
		}
	}
	if len(got["key_EXAMPLE_LOOSE"]) != 0 || !strings.Contains(strings.Join(report.Coverage.Gaps, "\n"), "1 keys in the Admin key list") {
		t.Errorf("unplaced key: %v, gaps %v", got["key_EXAMPLE_LOOSE"], report.Coverage.Gaps)
	}
}

func TestOpenAITextDiffAndOrganization(t *testing.T) {
	stateHome := t.TempDir()
	s := exampleOpenAI(t)
	r := runOpenAI(t, s, stateHome, testopenai.Key)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.errOut)
	}
	for _, want := range []string{"OpenAI key audit: 9 keys", "PROJECT", "example-a", "admin", "(organization)", "admin-key-unverified", "Not covered:"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}

	s.ProjectKeys["proj_EXAMPLE_B"] = nil
	diff := readReport(t, runOpenAI(t, s, stateHome, testopenai.Key, "--json")).Changes
	if diff.Status != model.SnapshotCompared || len(diff.Vanished) != 1 || len(diff.New) != 0 || len(diff.Changed) != 0 {
		t.Errorf("diff: %+v", diff)
	}

	s.OrgID = "org-OTHER"
	if r := runOpenAI(t, s, stateHome, testopenai.Key); r.code != 1 || r.out != "" || !strings.Contains(r.errOut, "different organization") {
		t.Errorf("other organization: %d %q", r.code, r.errOut)
	}
}

func TestOpenAIFailures(t *testing.T) {
	s := exampleOpenAI(t)
	// Never fall back to the inference key variable, and never send other keys.
	for _, key := range []string{"", "sk-proj-EXAMPLE"} {
		if r := runOpenAI(t, s, t.TempDir(), key); r.code != 1 || r.out != "" {
			t.Errorf("%q: %d %q", key, r.code, r.out)
		}
	}
	if got := s.Requests(); len(got) != 0 {
		t.Errorf("requests were sent: %v", got)
	}
	for _, path := range []string{"/v1/organization/projects/proj_EXAMPLE_B/api_keys", "/v1/organization/admin_api_keys"} {
		s.Fail[path] = []int{http.StatusForbidden}
		if r := runOpenAI(t, s, t.TempDir(), testopenai.Key); r.code != 1 || r.out != "" || strings.Contains(r.errOut, testopenai.Key) {
			t.Errorf("%s: %d %q %q", path, r.code, r.out, r.errOut)
		}
	}
}
