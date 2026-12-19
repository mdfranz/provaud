package cli

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
	"github.com/mdfranz/provaud/internal/provider/openai"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
	"github.com/mdfranz/provaud/internal/testanthropic"
	"github.com/mdfranz/provaud/internal/testopenai"
	"github.com/mdfranz/provaud/internal/testrouter"
)

// inventoryEnv runs commands against fakes of all three providers.
type inventoryEnv struct {
	router *testrouter.Server
	ant    *testanthropic.Server
	oai    *testopenai.Server
	vars   map[string]string
}

func newInventoryEnv(t *testing.T) *inventoryEnv {
	t.Helper()
	router := testrouter.New(t)
	router.Workspaces = []string{"ws-a", "ws-b"}
	router.Keys["ws-a"] = []string{"alpha", "shared"}
	router.Keys["ws-b"] = []string{"shared"}
	router.Members = map[string][]testrouter.Member{
		"ws-a": {{UserID: "user-a", Role: "admin"}},
		"ws-b": {{UserID: "user-a", Role: "member"}},
	}

	ant := testanthropic.New(t)
	ant.Keys = []map[string]any{exampleKey("key_EXAMPLE_ANT", "ant-key", "active", nil)}

	oai := testopenai.New(t)
	oai.Projects = []map[string]any{{"id": "proj_EXAMPLE", "name": "example-project", "status": "active"}}
	oai.ProjectKeys["proj_EXAMPLE"] = []map[string]any{projectKey("key_EXAMPLE_OAI", nil)}
	oai.Users = []map[string]any{{"id": "user-EXAMPLE", "email": "user@example.com", "name": "Example User", "role": "owner"}}

	return &inventoryEnv{router: router, ant: ant, oai: oai, vars: map[string]string{
		"OPENROUTER_MANAGEMENT_KEY": testrouter.Key,
		"ANTHROPIC_ADMIN_KEY":       testanthropic.Key,
		"OPENAI_ADMIN_KEY":          testopenai.Key,
		"XDG_STATE_HOME":            t.TempDir(),
		"XDG_CONFIG_HOME":           t.TempDir(),
	}}
}

func (e *inventoryEnv) run(t *testing.T, args ...string) result {
	t.Helper()
	sleep := func(context.Context, time.Duration) error { return nil }
	r := runCLI(t, args, e.vars, app.Options{
		Now:        func() time.Time { return openAINow },
		OpenRouter: openrouter.Options{BaseURL: e.router.URL},
		Anthropic:  anthropic.Options{BaseURL: e.ant.URL, Sleep: sleep},
		OpenAI:     openai.Options{BaseURL: e.oai.URL, Sleep: sleep},
	})
	for _, secret := range []string{testrouter.Key, testanthropic.Key, testopenai.Key, "Bearer"} {
		if strings.Contains(r.out+r.errOut, secret) {
			t.Errorf("credential in output: %+v", r)
		}
	}
	return r
}

type inventoryJSON struct {
	Target string           `json:"target"`
	Object string           `json:"object"`
	Items  []map[string]any `json:"items"`
	Error  string           `json:"error"`
}

func decodeInventory(t *testing.T, r result) []inventoryJSON {
	t.Helper()
	var out []inventoryJSON
	if err := json.Unmarshal([]byte(r.out), &out); err != nil {
		t.Fatalf("%v: %+v", err, r)
	}
	return out
}

func TestListEveryProviderAndObject(t *testing.T) {
	e := newInventoryEnv(t)
	for _, tc := range []struct {
		provider, object string
		want             []string
	}{
		{"openrouter", "keys", []string{"3 keys", "ID", "hash-ws-a-alpha", "WORKSPACE"}},
		{"openrouter", "workspaces", []string{"2 workspaces", "ws-a", "name of ws-b", "KEYS"}},
		{"openrouter", "users", []string{"2 users", "user-a", "admin", "member"}},
		{"anthropic", "keys", []string{"1 keys", "key_EXAMPLE_ANT", "ant-key", "OWNER"}},
		{"anthropic", "workspaces", []string{"wrkspc_EXAMPLE", "Example Workspace", "default"}},
		{"anthropic", "users", []string{"1 users", "user_EXAMPLE", "user@example.com"}},
		{"openai", "keys", []string{"1 keys", "key_EXAMPLE_OAI", "CLASS", "OWNER"}},
		{"openai", "projects", []string{"1 projects", "proj_EXAMPLE", "example-project"}},
		{"openai", "users", []string{"1 users", "user-EXAMPLE", "user@example.com"}},
	} {
		r := e.run(t, "list", tc.provider, tc.object)
		if r.code != 0 {
			t.Errorf("list %s %s: %+v", tc.provider, tc.object, r)
			continue
		}
		for _, want := range append(tc.want, "Not covered:") {
			if !strings.Contains(r.out, want) {
				t.Errorf("list %s %s lacks %q:\n%s", tc.provider, tc.object, want, r.out)
			}
		}
		for _, unwanted := range []string{"RISK", "FINDINGS", "===", "Snapshot"} {
			if strings.Contains(r.out, unwanted) {
				t.Errorf("list %s %s has %q:\n%s", tc.provider, tc.object, unwanted, r.out)
			}
		}
	}
}

func TestListAllTargetsOfSelectorJSON(t *testing.T) {
	e := newInventoryEnv(t)
	cfg := writeTempConfig(t, t.TempDir(), "config.json", `{"targets":[
		{"name":"one","provider":"openrouter","credentials":{"management":"env://OPENROUTER_MANAGEMENT_KEY"}},
		{"name":"two","provider":"openrouter","credentials":{"management":"env://MISSING"}}]}`)
	r := e.run(t, "list", "openrouter", "key", "--config", cfg, "--json")
	got := decodeInventory(t, r)
	if r.code != 1 || len(got) != 2 || got[0].Object != "keys" || len(got[0].Items) != 3 ||
		got[1].Error == "" || got[1].Items == nil {
		t.Fatalf("%+v", r)
	}
	if _, ok := got[0].Items[0]["findings"]; ok {
		t.Errorf("list has findings: %s", r.out)
	}
}

func TestGet(t *testing.T) {
	e := newInventoryEnv(t)

	r := e.run(t, "get", "openrouter", "key", "hash-ws-a-alpha")
	if r.code != 0 || !strings.Contains(r.out, "key_id:") || !strings.Contains(r.out, "hash-ws-a-alpha") ||
		strings.Contains(r.out, "hash-ws-b-shared") {
		t.Errorf("by ID: %+v", r)
	}
	r = e.run(t, "get", "openrouter", "key", "alpha", "--json")
	if got := decodeInventory(t, r); r.code != 0 || len(got[0].Items) != 1 || got[0].Items[0]["key_id"] != "hash-ws-a-alpha" {
		t.Errorf("by name: %+v", r)
	}
	r = e.run(t, "get", "openai", "user", "user@example.com")
	if r.code != 0 || !strings.Contains(r.out, "principal_id:") {
		t.Errorf("by email: %+v", r)
	}
	// One user in two workspaces is one object with two rows.
	r = e.run(t, "get", "openrouter", "user", "user-a", "--json")
	if got := decodeInventory(t, r); r.code != 0 || len(got[0].Items) != 2 {
		t.Errorf("memberships: %+v", r)
	}
	r = e.run(t, "get", "openrouter", "key", "shared")
	if r.code != 1 || r.out != "" || !strings.Contains(r.errOut, "hash-ws-a-shared") || !strings.Contains(r.errOut, "hash-ws-b-shared") {
		t.Errorf("ambiguous: %+v", r)
	}
	r = e.run(t, "get", "openai", "workspace", "nope")
	if r.code != 1 || !strings.Contains(r.errOut, `no workspace with ID or name "nope"`) || !strings.Contains(r.out, "Not covered:") {
		t.Errorf("not found: %+v", r)
	}
}

func TestListUsersWorkspaceColumn(t *testing.T) {
	e := newInventoryEnv(t)
	for provider, want := range map[string]bool{"openrouter": true, "anthropic": false, "openai": false} {
		r := e.run(t, "list", provider, "users")
		if r.code != 0 || strings.Contains(r.out, "WORKSPACE") != want {
			t.Errorf("%s: want WORKSPACE %v: %+v", provider, want, r)
		}
	}
}

func TestGetWithFailedTarget(t *testing.T) {
	e := newInventoryEnv(t)
	cfg := writeTempConfig(t, t.TempDir(), "config.json", `{"targets":[
		{"name":"one","provider":"openrouter","credentials":{"management":"env://OPENROUTER_MANAGEMENT_KEY"}},
		{"name":"two","provider":"openrouter","credentials":{"management":"env://MISSING"}}]}`)
	r := e.run(t, "get", "openrouter", "key", "nope", "--config", cfg)
	if r.code != 1 || !strings.Contains(r.errOut, "1 of 2 targets failed") || strings.Contains(r.errOut, "was found") ||
		!strings.Contains(r.out, "ERROR (coverage gap)") || strings.Contains(r.out, "\n\nNot covered:") {
		t.Errorf("%+v", r)
	}
}

func TestInventoryShortUsageLookback(t *testing.T) {
	e := newInventoryEnv(t)
	if r := e.run(t, "list", "anthropic", "keys", "--usage-lookback-days", "7"); r.code != 0 {
		t.Errorf("%+v", r)
	}
	r := e.run(t, "list", "anthropic", "keys", "--usage-lookback-days", "2")
	msg, _, _ := strings.Cut(r.errOut, "\n")
	if r.code != 2 || !strings.Contains(msg, "at least 3") || strings.Contains(msg, "--stale-days") {
		t.Errorf("%+v", r)
	}
}

func TestInventorySavesNoSnapshot(t *testing.T) {
	e := newInventoryEnv(t)
	state := t.TempDir()
	if r := e.run(t, "list", "openrouter", "keys", "--state", "--state-dir", state); r.code != 0 {
		t.Fatalf("%+v", r)
	}
	entries, err := os.ReadDir(state)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if slices.ContainsFunc(names, func(n string) bool { return !strings.HasPrefix(n, "provaud.db") }) {
		t.Errorf("state directory holds more than the request database: %v", names)
	}
	r := e.run(t, "audit", "openrouter", "--state", "--state-dir", state)
	if r.code != 0 || !strings.Contains(r.out, "No previous snapshot") {
		t.Errorf("%+v", r)
	}
}

func TestInventoryUsage(t *testing.T) {
	e := newInventoryEnv(t)
	for _, args := range [][]string{
		{"list"}, {"list", "openrouter"}, {"list", "openrouter", "invites"}, {"list", "openrouter", "keys", "extra"},
		{"get", "openrouter", "keys"}, {"get", "openrouter", "keys", ""},
		{"list", "openrouter", "keys", "--stale-days", "5"}, {"list", "doubleword", "keys"},
		{"list", "openrouter", "keys", "--state-dir", t.TempDir()},
		{"get", "openrouter", "key", "alpha", "--state-dir", t.TempDir()},
	} {
		if r := e.run(t, args...); r.code != 2 || r.errOut == "" {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if n := len(e.router.Requests()); n != 0 {
		t.Errorf("bad usage made %d requests", n)
	}
	// Flags may come anywhere, and "--" ends them.
	if r := e.run(t, "list", "--json", "openrouter", "--state", "--state-dir", t.TempDir(), "keys"); r.code != 0 || !strings.HasPrefix(r.out, "[") {
		t.Errorf("%+v", r)
	}
	if r := e.run(t, "get", "openrouter", "key", "--", "-nope"); r.code != 1 || !strings.Contains(r.errOut, `"-nope"`) {
		t.Errorf("%+v", r)
	}
}

func TestOwnerLabelCreatorFallback(t *testing.T) {
	principals := map[string]model.Principal{"user_EXAMPLE": {Email: "user@example.com"}}
	for _, tc := range []struct {
		name string
		key  model.Key
		want string
	}{
		{"anthropic creator only", model.Key{Provider: "anthropic", CreatedBy: "user_EXAMPLE"}, "-"},
		{"anthropic owner", model.Key{Provider: "anthropic", OwnerID: "user_EXAMPLE", CreatedBy: "other"}, "user@example.com"},
		{"openrouter creator", model.Key{Provider: "openrouter", CreatedBy: "user_EXAMPLE"}, "user@example.com"},
	} {
		if got := ownerLabel(tc.key, principals); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
