package tui

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
)

func ptr[T any](v T) *T { return &v }

// twoTargets is a model with two ready targets built from placeholder reports,
// so the views can be checked without a provider.
func twoTargets(t *testing.T) *Model {
	t.Helper()
	m := New(context.Background(), Config{
		Targets: []config.Target{{Name: "example-one", Provider: "openai"}, {Name: "example-two", Provider: "anthropic"}},
		Now:     func() time.Time { return testNow },
	})
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	created := testNow.AddDate(0, 0, -20)
	used := testNow.AddDate(0, 0, -3)
	expires := testNow.AddDate(0, 6, 0)
	one := model.Report{
		OrgID:      "org_EXAMPLE",
		Principals: []model.Principal{{ID: "user_EXAMPLE", Name: "Example Person", Email: "person@example.com"}},
		Coverage: model.Coverage{
			Partial: true, Reason: "cannot list projects; only the default project is covered",
			Gaps: []string{"no audit log is available", "usage by country is not collected"}, WorkspaceIDs: []string{"proj_EXAMPLE"},
		},
		OrgFindings: []model.Finding{{Check: "admin-keys", Severity: model.Medium, Detail: "3 admin keys"}},
		Posture: &model.Posture{
			CredentialType: "admin_key", AuditLogEnabled: ptr(false),
			Findings: []model.Finding{{Check: "admin-key-unverified", Severity: model.Low, Detail: "confirm its permissions"}},
		},
		Keys: []model.AuditedKey{{
			Key: model.Key{
				Target: "example-one", Provider: "openai", OrgID: "org_EXAMPLE", ID: "key_EXAMPLE", Name: "example-key", Hint: "sk-***EXAMPLE",
				Class: "inference", ContainerID: "proj_EXAMPLE", ContainerName: "example-project", CreatedBy: "user_EXAMPLE", CreatedByType: "user",
				OwnerID: "svc_EXAMPLE", OwnerType: "service_account", Status: model.StatusActive, CreatedAt: created,
				LastUsedAt: &used, LastUsedSource: model.LastUsedInferred, ExpiresAt: &expires,
				SpendLimitUSD: ptr(50.0), LimitReset: "monthly", LimitHasBYOK: true, UsageUSD: ptr(12.34), BYOKUsageUSD: ptr(1.25),
				Tags: []string{"team=example", "env=test"},
			},
			Findings: []model.Finding{
				{Check: "stale", Severity: model.High, Detail: "idle 40 days"},
				{Check: "no-expiry", Severity: model.Medium, Detail: "never expires"},
			},
		}},
	}
	two := model.Report{
		Coverage: model.Coverage{Gaps: []string{}, WorkspaceIDs: []string{}},
		Keys: []model.AuditedKey{{Key: model.Key{
			Target: "example-two", Provider: "anthropic", ID: "key_TWO", Name: "second-key", CreatedBy: "user_UNKNOWN", CreatedByType: "user",
			Status: model.StatusActive, CreatedAt: created, LastUsedSource: model.LastUsedUnavailable,
		}}},
	}
	m.Update(auditMsg{idx: 0, gen: 1, report: one})
	m.Update(auditMsg{idx: 1, gen: 1, report: two})
	return m
}

func TestDetailShowsTheFullRecord(t *testing.T) {
	m := twoTargets(t)
	send(t, m, press(t, "enter"))
	got := plain(m)
	for _, want := range []string{
		"Key: example-key", "key_EXAMPLE", "example-one (openai)", "org_EXAMPLE", "inference", "sk-***EXAMPLE",
		"example-project (proj_EXAMPLE)", "active",
		"2026-11-11 (20d ago)",                               // created
		"Example Person <person@example.com> (user_EXAMPLE)", // creator resolved from principals
		"svc_EXAMPLE (service_account)",                      // owner with no principal: raw ID and type
		"2026-11-28 00:00 UTC (3d ago), inferred from usage",
		"2027-06-01 (in 182d)", "$50.00 monthly (includes BYOK)", "$12.34", "$1.25", "team=example, env=test",
		"Findings (2)", "[high] stale: idle 40 days", "[medium] no-expiry: never expires",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("detail missing %q:\n%s", want, got)
		}
	}
}

func TestDetailFallsBackToRawIDsAndExplainsMissingData(t *testing.T) {
	m := twoTargets(t)
	send(t, m, press(t, "2")) // example-one tab... then the second target
	send(t, m, press(t, "3"))
	send(t, m, press(t, "enter"))
	got := plain(m)
	for _, want := range []string{"Key: second-key", "user_UNKNOWN (user)", "unavailable from this provider", "Expires        never", "not reported", "Findings (0)", "none"} {
		if !strings.Contains(got, want) {
			t.Errorf("detail missing %q:\n%s", want, got)
		}
	}
}

func TestDetailOnTheAllTabUsesTheKeysOwnTarget(t *testing.T) {
	m := twoTargets(t)
	// The All tab lists example-one's key first, then example-two's.
	send(t, m, press(t, "down"))
	send(t, m, press(t, "d"))
	if got := plain(m); !strings.Contains(got, "Key: second-key") || strings.Contains(got, "Example Person") {
		t.Errorf("the second row must open the second target's key:\n%s", got)
	}
	send(t, m, press(t, "esc"))
	if m.table.Cursor() != 1 {
		t.Errorf("esc must keep the selected row; cursor = %d", m.table.Cursor())
	}
	send(t, m, press(t, "up"))
	send(t, m, press(t, "enter"))
	if got := plain(m); !strings.Contains(got, "Example Person <person@example.com>") {
		t.Errorf("the first row's creator should resolve against its own target:\n%s", got)
	}
}

func TestDetailKeysAndEmptyTable(t *testing.T) {
	m := twoTargets(t)
	send(t, m, press(t, "enter"))
	if m.mode != modeDetail {
		t.Fatal("enter should open the detail")
	}
	// Tabs belong to the table; the detail is one target's key.
	send(t, m, press(t, "tab"))
	send(t, m, press(t, "3"))
	if m.mode != modeDetail || m.active != 0 {
		t.Errorf("tab keys must not switch tabs inside a detail: mode=%v active=%d", m.mode, m.active)
	}
	send(t, m, press(t, "enter")) // enter again closes it
	if m.mode != modeTable {
		t.Error("enter should close the detail")
	}
	send(t, m, press(t, "d"))
	send(t, m, press(t, "esc"))
	if m.mode != modeTable {
		t.Error("esc should close the detail")
	}

	empty := New(context.Background(), Config{Targets: []config.Target{{Name: "example", Provider: "openai"}}})
	send(t, empty, press(t, "enter"))
	if empty.mode != modeTable {
		t.Error("enter on an empty table must not open a detail")
	}
}

func TestCoverageViewShowsGapsFindingsAndPosture(t *testing.T) {
	m := twoTargets(t)
	send(t, m, press(t, "2"))
	send(t, m, press(t, "c"))
	got := plain(m)
	for _, want := range []string{
		"Coverage: example-one", "org_EXAMPLE", "partial: cannot list projects; only the default project is covered",
		"1 covered", "no audit log is available", "usage by country is not collected",
		"[medium] admin-keys: 3 admin keys", "admin_key", "Read-only      no", "Audit log      disabled",
		"[low] admin-key-unverified: confirm its permissions",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("coverage missing %q:\n%s", want, got)
		}
	}
	send(t, m, press(t, "c"))
	if m.mode != modeTable {
		t.Error("c should close the coverage view")
	}

	// A target without posture says so, and tabs switch inside the view.
	send(t, m, press(t, "c"))
	send(t, m, press(t, "3"))
	if got := plain(m); !strings.Contains(got, "Coverage: example-two") || !strings.Contains(got, "not reported for this provider") || !strings.Contains(got, "complete") {
		t.Errorf("second target's coverage:\n%s", got)
	}
}

func TestCoverageOnTheAllTabHasASectionPerTarget(t *testing.T) {
	m := twoTargets(t)
	m.states[1].status, m.states[1].err = statusFailed, "provider said no"
	send(t, m, press(t, "c"))
	got := plain(m)
	for _, want := range []string{"Coverage: All targets", "example-one (openai)", "example-two (anthropic)", "error: provider said no", "usage by country"} {
		if !strings.Contains(got, want) {
			t.Errorf("All-tab coverage missing %q:\n%s", want, got)
		}
	}
	m.states[1].status = statusLoading
	m.renderPane()
	if got := plain(m); !strings.Contains(got, "loading") {
		t.Errorf("a loading target should say so:\n%s", got)
	}
}

func TestOpenViewFollowsARefresh(t *testing.T) {
	m := twoTargets(t)
	send(t, m, press(t, "enter"))
	// The target's next audit no longer lists the key.
	m.Update(auditMsg{idx: 0, gen: m.states[0].gen, report: model.Report{}})
	if m.mode != modeTable || !strings.Contains(m.notice, "no longer listed") {
		t.Errorf("a vanished key should close its detail: mode=%v notice=%q", m.mode, m.notice)
	}
	// A key that is still there updates in place.
	m = twoTargets(t)
	send(t, m, press(t, "enter"))
	r := *m.states[0].report
	r.Keys = []model.AuditedKey{r.Keys[0]}
	r.Keys[0].Name = "renamed-EXAMPLE"
	m.Update(auditMsg{idx: 0, gen: m.states[0].gen, report: r})
	if m.mode != modeDetail || !strings.Contains(plain(m), "Key: renamed-EXAMPLE") {
		t.Errorf("an open detail should show the refreshed key:\n%s", plain(m))
	}
	// Another target finishing leaves the detail alone.
	m.Update(auditMsg{idx: 1, gen: m.states[1].gen, report: model.Report{}})
	if m.mode != modeDetail {
		t.Error("another target's audit must not close this detail")
	}
}

func TestRefreshInsideTheViews(t *testing.T) {
	f := newFakes(t)
	m := New(context.Background(), f.config())
	start(t, m)
	f.clock = f.clock.Add(DefaultCooldown + time.Second)
	send(t, m, press(t, "3")) // anthropic
	send(t, m, press(t, "enter"))
	before := len(f.ant.Requests())
	_, cmd := m.Update(press(t, "r"))
	if cmd == nil || m.states[1].status != statusLoading || m.states[0].status != statusReady {
		t.Fatal("r in a detail refreshes only that key's target")
	}
	exec(t, m, cmd)
	if len(f.ant.Requests()) <= before {
		t.Error("the refresh made no requests")
	}
	if m.mode != modeDetail || !strings.Contains(plain(m), "Key: ant-key-EXAMPLE") {
		t.Errorf("the detail should survive a refresh:\n%s", plain(m))
	}
	send(t, m, press(t, "esc"))
	send(t, m, press(t, "c"))
	if got := plain(m); !strings.Contains(got, "Coverage: anthropic") || !strings.Contains(got, "Posture") || !strings.Contains(got, "Gaps") {
		t.Errorf("real collector coverage:\n%s", got)
	}
}

// Long values must wrap and long views must scroll, never run off the window.
func TestViewsFitAndScroll(t *testing.T) {
	m := twoTargets(t)
	long := strings.Repeat("very-long-unbroken-value-", 20)
	for i := 0; i < 60; i++ {
		m.states[0].report.Coverage.Gaps = append(m.states[0].report.Coverage.Gaps, fmt.Sprintf("gap %d %s", i, long))
	}
	m.states[0].report.Keys[0].Name = long
	m.refreshRows()
	for _, size := range [][2]int{{90, 20}, {120, 30}, {200, 50}} {
		m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		for _, open := range []string{"enter", "c"} {
			send(t, m, press(t, open))
			for _, line := range strings.Split(plain(m), "\n") {
				if w := ansi.StringWidth(line); w > size[0] {
					t.Fatalf("%v %s: line is %d wide: %q", size, open, w, line)
				}
			}
			if n := lineCount(m); n > size[1] {
				t.Errorf("%v %s: view is %d lines", size, open, n)
			}
			send(t, m, press(t, "esc"))
		}
	}
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 24})
	send(t, m, press(t, "2"))
	send(t, m, press(t, "c"))
	if strings.Contains(plain(m), "gap 59") {
		t.Fatal("setup: the last gap should be below the fold")
	}
	for i := 0; i < 400 && !strings.Contains(plain(m), "gap 59"); i++ {
		send(t, m, press(t, "down"))
	}
	if !strings.Contains(plain(m), "gap 59") {
		t.Error("scrolling down never reached the last gap")
	}
}

func TestViewsSanitizeProviderStrings(t *testing.T) {
	render := func(hostile bool) string {
		bad := func(s string) string {
			if hostile {
				return s
			}
			return "x"
		}
		osc, csi, bidi := bad("\x1b]0;pwned\x07"), bad("\x1b[2J\x1b[31m"), bad("a\u202eb")
		m := New(context.Background(), Config{Targets: []config.Target{{Name: "t", Provider: "p"}}})
		m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
		m.Update(auditMsg{idx: 0, gen: 1, report: model.Report{
			OrgID:       osc + "org",
			Principals:  []model.Principal{{ID: "u1", Name: csi + "who" + bidi, Email: osc + "e@example.com"}},
			Coverage:    model.Coverage{Partial: true, Reason: csi + "reason" + bidi, Gaps: []string{osc + "gap\n" + csi}},
			OrgFindings: []model.Finding{{Check: osc + "check", Severity: model.Severity(csi + "high"), Detail: bidi + "detail"}},
			Posture:     &model.Posture{CredentialType: osc + "type", Findings: []model.Finding{{Check: "c", Severity: model.Low, Detail: csi}}},
			Keys: []model.AuditedKey{{
				Key: model.Key{
					Name: csi + "name", Hint: osc, ContainerName: bidi, CreatedBy: "u1", OwnerID: osc + "owner", OwnerType: csi,
					Tags: []string{osc, csi}, LimitReset: bidi, Class: csi, OrgID: osc,
				},
				Findings: []model.Finding{{Check: osc + "stale", Severity: model.Severity(csi), Detail: bidi + "detail" + csi}},
			}},
		}})
		out := ""
		send(t, m, press(t, "enter"))
		out += m.View().Content
		send(t, m, press(t, "esc"))
		send(t, m, press(t, "c"))
		return out + m.View().Content
	}
	got := render(true)
	for i, r := range got {
		if r == 0x1b && !sgr.MatchString(got[i:]) {
			t.Fatalf("a non-SGR escape reached the screen at byte %d: %q", i, got[i:min(i+20, len(got))])
		}
	}
	for _, r := range ansi.Strip(got) {
		if (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) || r == 0x202e {
			t.Fatalf("control or bidi character %U reached the screen", r)
		}
	}
	if a, b := strings.Count(got, "\x1b"), strings.Count(render(false), "\x1b"); a != b {
		t.Errorf("hostile data produced %d escapes, benign data %d", a, b)
	}
}

// A refresh or a resize rebuilds the rows; the selected row must stay put.
func TestSelectionSurvivesRefreshAndResize(t *testing.T) {
	m := twoTargets(t)
	send(t, m, press(t, "down"))
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	if m.table.Cursor() != 1 {
		t.Errorf("a resize moved the selection to row %d", m.table.Cursor())
	}
	m.Update(auditMsg{idx: 0, gen: m.states[0].gen, report: *m.states[0].report})
	if m.table.Cursor() != 1 {
		t.Errorf("a refresh moved the selection to row %d", m.table.Cursor())
	}
	// Fewer rows than the cursor: clamp to the last row.
	m.Update(auditMsg{idx: 1, gen: m.states[1].gen, report: model.Report{}})
	if m.table.Cursor() != 0 {
		t.Errorf("cursor = %d after the list shrank, want 0", m.table.Cursor())
	}
}
