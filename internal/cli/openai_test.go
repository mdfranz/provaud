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
		projectKey("key_EXAMPLE_GONE", map[string]any{"status": "inactive", "deleted_at": old, "expires_at": nil}),
	}
	// The fake refuses to list these, as the real API does for an archived project.
	s.ProjectKeys["proj_EXAMPLE_B"] = []map[string]any{projectKey("key_EXAMPLE_HIDDEN", nil)}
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
	if !slices.Contains(report.Coverage.Gaps, "keys in 1 archived project are not listed: OpenAI lists keys only for active projects") {
		t.Errorf("no archived-project gap: %v", report.Coverage.Gaps)
	}
	for _, req := range s.Requests() {
		if strings.Contains(req, "proj_EXAMPLE_B/api_keys") {
			t.Errorf("listed keys of an archived project: %s", req)
		}
	}
}

func TestOpenAIExcessAdminAndUnplacedKeys(t *testing.T) {
	s := testopenai.New(t)
	old := openAINow.AddDate(-1, 0, 0).Unix()
	s.AdminKeys = []map[string]any{
		adminKey("key_EXAMPLE_1", nil), adminKey("key_EXAMPLE_2", nil), adminKey("key_EXAMPLE_3", nil),
		adminKey("key_EXAMPLE_LOOSE", map[string]any{
			"redacted_value": "sk-proj-***EXAMPLE", "created_at": old, "last_used_at": old, "expires_at": nil,
		}),
	}
	report := readReport(t, runOpenAI(t, s, t.TempDir(), testopenai.Key, "--json"))
	got := checksByName(report)
	for _, id := range []string{"key_EXAMPLE_1", "key_EXAMPLE_2", "key_EXAMPLE_3"} {
		if !slices.Equal(got[id], []string{"excess-admin"}) {
			t.Errorf("%s: %v", id, got[id])
		}
	}
	if len(got["key_EXAMPLE_LOOSE"]) != 0 || !strings.Contains(strings.Join(report.Coverage.Gaps, "\n"), "active status could not be confirmed") {
		t.Errorf("unplaced key: %v, gaps %v", got["key_EXAMPLE_LOOSE"], report.Coverage.Gaps)
	}
	i := slices.IndexFunc(report.Keys, func(k model.AuditedKey) bool { return k.ID == "key_EXAMPLE_LOOSE" })
	if i < 0 || report.Keys[i].Status != model.StatusUnknown || keyRow(report.Keys[i], report.GeneratedAt)[0] != "unknown" {
		t.Error("unplaced project key should have unknown status and risk")
	}
}

func TestOpenAIMissingLastUse(t *testing.T) {
	s := testopenai.New(t)
	old := openAINow.AddDate(-1, 0, 0).Unix()
	s.Projects = []map[string]any{{"id": "proj_EXAMPLE", "name": "example-project", "status": "active"}}
	s.ProjectKeys["proj_EXAMPLE"] = []map[string]any{
		projectKey("key_EXAMPLE_PROJECT", map[string]any{"created_at": old, "last_used_at": nil, "expires_at": nil}),
	}
	admin := adminKey("key_EXAMPLE_ADMIN", map[string]any{"created_at": old, "expires_at": nil})
	delete(admin, "last_used_at")
	s.AdminKeys = []map[string]any{admin}
	report := readReport(t, runOpenAI(t, s, t.TempDir(), testopenai.Key, "--json"))
	if len(report.Keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(report.Keys))
	}
	checks := checksByName(report)
	for _, k := range report.Keys {
		if k.LastUsedAt != nil || k.LastUsedSource != model.LastUsedUnavailable || keyRow(k, report.GeneratedAt)[4] != "unknown" {
			t.Errorf("last use should be unknown for %s", k.ID)
		}
		if !slices.Equal(checks[k.ID], []string{"no-expiry", "old"}) {
			t.Errorf("%s: got checks %v, want no-expiry and old", k.ID, checks[k.ID])
		}
	}
}

func TestOpenAIUnnamedKeys(t *testing.T) {
	s := testopenai.New(t)
	unnamed := adminKey("key_EXAMPLE_A", nil)
	delete(unnamed, "name")
	s.AdminKeys = []map[string]any{unnamed, adminKey("key_EXAMPLE_B", map[string]any{"name": nil})}
	report := readReport(t, runOpenAI(t, s, t.TempDir(), testopenai.Key, "--json"))
	if len(report.Keys) != 2 {
		t.Fatalf("got %d keys, want 2", len(report.Keys))
	}
	for _, k := range report.Keys {
		if len(k.Findings) > 0 {
			t.Errorf("unnamed key %s had findings: %+v", k.ID, k.Findings)
		}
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

	a := s.ProjectKeys["proj_EXAMPLE_A"]
	s.ProjectKeys["proj_EXAMPLE_A"] = slices.DeleteFunc(slices.Clone(a), func(k map[string]any) bool { return k["id"] == "key_EXAMPLE_GONE" })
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
	for _, path := range []string{"/v1/organization/projects/proj_EXAMPLE_A/api_keys", "/v1/organization/admin_api_keys"} {
		s.Fail[path] = []int{http.StatusForbidden}
		if r := runOpenAI(t, s, t.TempDir(), testopenai.Key); r.code != 1 || r.out != "" || strings.Contains(r.errOut, testopenai.Key) {
			t.Errorf("%s: %d %q %q", path, r.code, r.out, r.errOut)
		}
	}
}

func exampleOwners(t *testing.T) *testopenai.Server {
	t.Helper()
	s := testopenai.New(t)
	s.PageSize = 2
	s.Projects = []map[string]any{
		{"id": "proj_EXAMPLE_A", "name": "example-a", "status": "active"},
		{"id": "proj_EXAMPLE_B", "name": "example-b", "status": "archived"},
	}
	// Three users span two pages; the last one owns the Admin key.
	s.Users = []map[string]any{
		{"id": "user-EXAMPLE", "name": "Example Person", "email": "person@example.com", "role": "owner"},
		{"id": "user-EXAMPLE-2", "name": "Other Person", "email": "other@example.com", "role": "reader"},
		{"id": "user-EXAMPLE-3", "name": "Admin Person", "email": "admin@example.com", "role": "owner"},
	}
	s.ServiceAccounts["proj_EXAMPLE_A"] = []map[string]any{{"id": "svc_EXAMPLE", "name": "example-bot", "role": "member"}}
	s.ProjectKeys["proj_EXAMPLE_A"] = []map[string]any{
		projectKey("key_EXAMPLE_USER", nil),
		projectKey("key_EXAMPLE_BOT", map[string]any{"owner": map[string]any{
			"type": "service_account", "service_account": map[string]any{"id": "svc_EXAMPLE"},
		}}),
		projectKey("key_EXAMPLE_LEFT", map[string]any{"owner": map[string]any{
			"type": "user", "user": map[string]any{"id": "user-EXAMPLE-GONE"},
		}}),
		// The listing names this owner although they are not in the user list.
		projectKey("key_EXAMPLE_INLINE", map[string]any{"owner": map[string]any{
			"type": "user", "user": map[string]any{"id": "user-EXAMPLE-FORMER", "name": "Former Person", "email": "former@example.com"},
		}}),
	}
	s.AdminKeys = []map[string]any{adminKey("key_EXAMPLE_ADMIN", map[string]any{
		"owner": map[string]any{"type": "user", "id": "user-EXAMPLE-3"},
	})}
	return s
}

func TestOpenAIOwnerNames(t *testing.T) {
	s := exampleOwners(t)
	r := runOpenAI(t, s, t.TempDir(), testopenai.Key, "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.errOut)
	}
	report := readReport(t, r)
	want := map[string][3]string{ // owner ID, name, email
		"key_EXAMPLE_USER":   {"user-EXAMPLE", "Example Person", "person@example.com"},
		"key_EXAMPLE_BOT":    {"svc_EXAMPLE", "example-bot", ""},
		"key_EXAMPLE_LEFT":   {"user-EXAMPLE-GONE", "", ""},
		"key_EXAMPLE_INLINE": {"user-EXAMPLE-FORMER", "Former Person", "former@example.com"},
		"key_EXAMPLE_ADMIN":  {"user-EXAMPLE-3", "Admin Person", "admin@example.com"},
	}
	if len(report.Keys) != len(want) {
		t.Fatalf("%d keys, want %d", len(report.Keys), len(want))
	}
	for _, k := range report.Keys {
		if got := [3]string{k.OwnerID, k.OwnerName, k.OwnerEmail}; got != want[k.ID] {
			t.Errorf("%s: owner %v, want %v", k.ID, got, want[k.ID])
		}
	}
	if !slices.Contains(report.Coverage.Gaps, "1 key has an owner who is not a current user or service account: the owner ID is shown") {
		t.Errorf("no unresolved-owner gap: %v", report.Coverage.Gaps)
	}
	for _, req := range s.Requests() {
		if strings.Contains(req, "proj_EXAMPLE_B/service_accounts") {
			t.Errorf("listed service accounts of an archived project: %s", req)
		}
	}

	text := runOpenAI(t, s, t.TempDir(), testopenai.Key)
	for _, want := range []string{"OWNER", "person@example.com", "example-bot", "user-EXAMPLE-GONE"} {
		if !strings.Contains(text.out, want) {
			t.Errorf("output lacks %q:\n%s", want, text.out)
		}
	}
}

func TestOpenAIOwnerListsRefused(t *testing.T) {
	s := exampleOwners(t)
	s.Fail["/v1/organization/users"] = []int{http.StatusForbidden}
	s.Fail["/v1/organization/projects/proj_EXAMPLE_A/service_accounts"] = []int{http.StatusForbidden}
	r := runOpenAI(t, s, t.TempDir(), testopenai.Key, "--json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.errOut)
	}
	report := readReport(t, r)
	for _, k := range report.Keys {
		// Only the owner named by the key listing itself keeps a name.
		named := k.ID == "key_EXAMPLE_INLINE"
		if (k.OwnerName != "") != named || k.OwnerID == "" {
			t.Errorf("%s: owner should be the bare ID unless the listing named it: %+v", k.ID, k.Key)
		}
	}
	gaps := strings.Join(report.Coverage.Gaps, "\n")
	for _, want := range []string{"user names are unavailable", "service account names are unavailable"} {
		if !strings.Contains(gaps, want) {
			t.Errorf("gaps lack %q: %v", want, report.Coverage.Gaps)
		}
	}
	if strings.Contains(gaps, "not a current user") {
		t.Errorf("owners were reported missing though the lists could not be read: %v", report.Coverage.Gaps)
	}

	s.Fail["/v1/organization/users"] = []int{http.StatusBadRequest}
	if r := runOpenAI(t, s, t.TempDir(), testopenai.Key); r.code != 1 || !strings.Contains(r.errOut, "users:") {
		t.Errorf("other failure: %d %q", r.code, r.errOut)
	}
}

func TestOpenAIOwnerNamesInline(t *testing.T) {
	s := testopenai.New(t)
	s.Projects = []map[string]any{{"id": "proj_EXAMPLE", "name": "example-project", "status": "active"}}
	s.ProjectKeys["proj_EXAMPLE"] = []map[string]any{
		projectKey("key_EXAMPLE", map[string]any{"owner": map[string]any{
			"type": "user", "user": map[string]any{"id": "user-EXAMPLE", "name": "Example Person", "email": "person@example.com"},
		}}),
		projectKey("key_EXAMPLE_BOT", map[string]any{"owner": map[string]any{
			"type": "service_account", "service_account": map[string]any{"id": "svc_EXAMPLE", "name": "example-bot"},
		}}),
	}
	report := readReport(t, runOpenAI(t, s, t.TempDir(), testopenai.Key, "--json"))
	for _, k := range report.Keys {
		if k.OwnerName == "" {
			t.Errorf("%s: owner not named: %+v", k.ID, k.Key)
		}
	}
	for _, req := range s.Requests() {
		if strings.Contains(req, "/users") || strings.Contains(req, "/service_accounts") {
			t.Errorf("looked up owners the listing already named: %s", req)
		}
	}
}
