package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/openai"
	"github.com/mdfranz/provaud/internal/testopenai"
)

const exampleCaseID = "C-EXAMPLE1"

func exampleCase() map[string]any {
	return map[string]any{
		"id": exampleCaseID, "object": "safety.case", "created_at": int64(1796000000),
		"entity_identifier": "safety-id-EXAMPLE", "reason": "cyber_abuse",
		"notice": map[string]any{"type": "warning"},
	}
}

// caseTargets runs get against two OpenAI orgs: "owner" holds the case and
// "other" does not.
func caseTargets(t *testing.T, env map[string]string, args ...string) (result, *testopenai.Server, *testopenai.Server) {
	t.Helper()
	owner, other := testopenai.New(t), testopenai.New(t)
	owner.Cases[exampleCaseID] = exampleCase()
	cfg := writeTempConfig(t, t.TempDir(), "config.json", `{
  "targets": [
    {"name": "other", "provider": "openai", "credentials": {"admin": "env://OPENAI_ADMIN_KEY", "safety": "env://SAFETY_OTHER"}},
    {"name": "owner", "provider": "openai", "credentials": {"admin": "env://OPENAI_ADMIN_KEY", "safety": "env://SAFETY_OWNER"}}
  ]
}`)
	env["XDG_STATE_HOME"] = t.TempDir()
	opts := app.Options{
		TargetOptions: func(tgt config.Target, o app.Options) app.Options {
			url := other.URL
			if tgt.Name == "owner" {
				url = owner.URL
			}
			o.OpenAI = openai.Options{BaseURL: url, Sleep: func(context.Context, time.Duration) error { return nil }}
			return o
		},
	}
	return runCLI(t, append([]string{"get", "openai", "case", "--config", cfg}, args...), env, opts), owner, other
}

func TestSafetyCaseOwner(t *testing.T) {
	env := map[string]string{"SAFETY_OWNER": testopenai.SafetyKey, "SAFETY_OTHER": testopenai.SafetyKey}
	res, owner, other := caseTargets(t, env, exampleCaseID)
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.errOut)
	}
	for _, want := range []string{"owner   owns this case", "other   not found", "safety_identifier:  safety-id-EXAMPLE", "reason:             cyber_abuse", "notice:             warning"} {
		if !strings.Contains(res.out, want) {
			t.Errorf("output lacks %q:\n%s", want, res.out)
		}
	}
	for _, s := range []*testopenai.Server{owner, other} {
		if got := s.Requests(); !slices.Equal(got, []string{"GET /v1/safety/cases/" + exampleCaseID}) {
			t.Errorf("requests = %v", got)
		}
	}
	if strings.Contains(res.out+res.errOut+res.log, testopenai.SafetyKey) {
		t.Error("the safety key was printed")
	}
}

func TestSafetyCaseJSON(t *testing.T) {
	env := map[string]string{"SAFETY_OWNER": testopenai.SafetyKey, "SAFETY_OTHER": testopenai.SafetyKey}
	res, _, _ := caseTargets(t, env, exampleCaseID, "--json")
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.errOut)
	}
	var got []model.CaseLookup
	if err := json.Unmarshal([]byte(res.out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Result != model.CaseNotFound || got[1].Result != model.CaseOwned ||
		got[1].Case.SafetyIdentifier != "safety-id-EXAMPLE" || !got[1].Case.CreatedAt.Equal(time.Unix(1796000000, 0)) {
		t.Errorf("lookups = %+v", got)
	}
}

func TestSafetyCaseNowhere(t *testing.T) {
	env := map[string]string{"SAFETY_OWNER": testopenai.SafetyKey, "SAFETY_OTHER": testopenai.SafetyKey}
	res, _, _ := caseTargets(t, env, "C-EXAMPLE-MISSING")
	if res.code != 1 || !strings.Contains(res.errOut, "belongs to another organization or does not exist") {
		t.Errorf("exit %d, stderr %q", res.code, res.errOut)
	}
}

func TestSafetyCaseKeyProblems(t *testing.T) {
	// "other" has no safety key, and "owner" was given its Admin key.
	env := map[string]string{"SAFETY_OWNER": testopenai.Key}
	res, owner, _ := caseTargets(t, env, exampleCaseID)
	if res.code != 1 || !strings.Contains(res.errOut, "2 of 2 lookups failed") {
		t.Errorf("exit %d, stderr %q", res.code, res.errOut)
	}
	for _, want := range []string{"SAFETY_OTHER is not set", "an Admin API key cannot read safety cases"} {
		if !strings.Contains(res.out, want) {
			t.Errorf("output lacks %q:\n%s", want, res.out)
		}
	}
	if got := owner.Requests(); len(got) != 0 {
		t.Errorf("an Admin key was sent: %v", got)
	}
}

func TestSafetyCaseForbidden(t *testing.T) {
	// A restricted key without Safety: Read is refused like an Admin key.
	env := map[string]string{"SAFETY_OWNER": testopenai.SafetyKey, "SAFETY_OTHER": testopenai.NoScopeKey}
	res, _, other := caseTargets(t, env, exampleCaseID)
	if res.code != 0 {
		t.Fatalf("exit %d: %s", res.code, res.errOut)
	}
	if !strings.Contains(res.out, "403 You have insufficient permissions for this operation. Missing scopes: api.safety.read. (the safety key needs Safety: Read)") || len(other.Requests()) != 1 {
		t.Errorf("output:\n%s", res.out)
	}
}

func TestSafetyCaseUsage(t *testing.T) {
	for _, args := range [][]string{
		{"list", "openai", "cases"},
		{"get", "openai", "case", "C-EXAMPLE/../x"},
		{"get", "openai", "case", strings.Repeat("C", 129)},
	} {
		if res := runCLI(t, args, map[string]string{}, app.Options{}); res.code != 2 {
			t.Errorf("%v: exit %d, want 2", args, res.code)
		}
	}
}

func TestSafetyCaseOtherProvider(t *testing.T) {
	cfg := writeTempConfig(t, t.TempDir(), "config.json", `{"targets": [{"name": "router", "provider": "openrouter", "credentials": {"management": "env://X"}}]}`)
	res := runCLI(t, []string{"get", "router", "case", exampleCaseID, "--config", cfg}, map[string]string{"XDG_STATE_HOME": t.TempDir()}, app.Options{})
	if res.code != 1 || !strings.Contains(res.out, "has no safety case API") {
		t.Errorf("exit %d, out %q", res.code, res.out)
	}
}
