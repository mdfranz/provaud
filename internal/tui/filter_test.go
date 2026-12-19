package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
)

func pressSpecial(t *testing.T, s string) tea.KeyPressMsg {
	t.Helper()
	switch s {
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	default:
		return press(t, s)
	}
}

func typeText(t *testing.T, m *Model, s string) {
	t.Helper()
	for _, r := range s {
		m.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func ptrFloat(v float64) *float64 { return &v }

func filterFixture() (*Model, []model.AuditedKey, []model.AuditedKey) {
	t1 := testNow.Add(-24 * time.Hour)
	t2 := testNow.Add(-10 * 24 * time.Hour)
	orKeys := []model.AuditedKey{
		{
			Key: model.Key{
				Target: "openrouter", Provider: "openrouter",
				ID: "hash-alpha-EXAMPLE", Name: "alpha-key", Hint: "sk-or-111",
				ContainerID: "ws-prod", ContainerName: "Production",
				CreatedBy: "creator-1", Status: model.StatusActive,
				LastUsedAt: &t1, SpendLimitUSD: ptrFloat(100), UsageUSD: ptrFloat(25),
				Tags: []string{"env=prod"},
			},
			Findings: []model.Finding{{Check: "no-expiry", Severity: model.Low, Detail: "no expiry"}},
		},
		{
			Key: model.Key{
				Target: "openrouter", Provider: "openrouter",
				ID: "hash-beta-EXAMPLE", Name: "beta-key", Hint: "sk-or-222",
				ContainerID: "ws-dev", ContainerName: "Staging",
				OwnerID: "owner-2", Status: model.StatusDisabled,
				LastUsedAt: &t2, SpendLimitUSD: ptrFloat(50), UsageUSD: ptrFloat(50),
				Tags: []string{"team=ml"},
			},
			Findings: []model.Finding{{Check: "disabled", Severity: model.High, Detail: "disabled"}},
		},
	}
	antKeys := []model.AuditedKey{
		{
			Key: model.Key{
				Target: "anthropic", Provider: "anthropic",
				ID: "key_ant_EXAMPLE", Name: "gamma-key", Hint: "sk-ant-333",
				ContainerID: "wrkspc_1", ContainerName: "Research",
				Status: model.StatusExpired,
			},
			Findings: []model.Finding{{Check: "stale", Severity: model.Medium, Detail: "stale"}},
		},
	}
	m := New(context.Background(), Config{
		Targets: []config.Target{config.OpenRouter(), config.Anthropic()},
		Now:     func() time.Time { return testNow },
	})
	m.Update(auditMsg{idx: 0, gen: 1, report: model.Report{Keys: orKeys}})
	m.Update(auditMsg{idx: 1, gen: 1, report: model.Report{Keys: antKeys}})
	return m, orKeys, antKeys
}

func TestSearchNarrowsAndClears(t *testing.T) {
	m, _, _ := filterFixture()

	// Enter search mode; rows must stay visible, and typing q/r/f/s must type
	// into search, not trigger shortcuts.
	m.Update(pressSpecial(t, "/"))
	if !m.searching {
		t.Fatal("expected search mode")
	}
	if got := len(m.table.Rows()); got != 3 {
		t.Fatalf("pressing / should keep all 3 rows, got %d", got)
	}
	// Pressing enter straight after / keeps the rows and exits search mode.
	m.Update(pressSpecial(t, "enter"))
	if m.searching || len(m.table.Rows()) != 3 {
		t.Fatalf("enter straight after / should exit search and keep 3 rows, got searching=%v rows=%d", m.searching, len(m.table.Rows()))
	}
	m.Update(pressSpecial(t, "/"))

	// Match across every searchable field (case-insensitive).
	cases := []struct {
		query string
		want  string
	}{
		{"ALPHA", "alpha-key"},
		{"hash-beta-example", "beta-key"},
		{"sk-ant-333", "gamma-key"},
		{"production", "alpha-key"},
		{"ws-dev", "beta-key"},
		{"owner-2", "beta-key"},
		{"creator-1", "alpha-key"},
		{"team=ml", "beta-key"},
	}
	for _, tc := range cases {
		m.searchInput.SetValue("")
		typeText(t, m, tc.query)
		got := plain(m)
		if !strings.Contains(got, tc.want) {
			t.Errorf("query %q should match %q:\n%s", tc.query, tc.want, got)
		}
		if !strings.Contains(got, "1 All (1/3)") {
			t.Errorf("tab count should show 1/3 for query %q:\n%s", tc.query, got)
		}
	}

	// Pressing enter keeps the search active and exits input mode.
	m.searchInput.SetValue("")
	typeText(t, m, "alpha")
	m.Update(pressSpecial(t, "enter"))
	if m.searching {
		t.Error("enter should exit search input mode")
	}
	if !strings.Contains(plain(m), "1 All (1/3)") || !strings.Contains(plain(m), "search: alpha") {
		t.Errorf("kept search should remain active:\n%s", plain(m))
	}

	// Pressing esc clears the kept search and restores all keys.
	m.Update(pressSpecial(t, "esc"))
	got := plain(m)
	if !strings.Contains(got, "1 All (3)") || !strings.Contains(got, "beta-key") || !strings.Contains(got, "gamma-key") {
		t.Errorf("esc should restore all keys:\n%s", got)
	}

	// esc directly from search mode also clears and exits.
	m.Update(pressSpecial(t, "/"))
	typeText(t, m, "qrf")
	m.Update(pressSpecial(t, "esc"))
	if m.searching || m.searchQuery() != "" {
		t.Errorf("esc from search mode should clear and exit, got searching=%v q=%q", m.searching, m.searchQuery())
	}
}

func TestStatusAndFindingsFilters(t *testing.T) {
	m, _, _ := filterFixture()

	// Cycle status filter: all -> active -> disabled -> expired -> all.
	for _, want := range []struct {
		status string
		key    string
		count  string
	}{
		{"status: active", "alpha-key", "1 All (1/3)"},
		{"status: disabled", "beta-key", "1 All (1/3)"},
		{"status: expired", "gamma-key", "1 All (1/3)"},
	} {
		m.Update(pressSpecial(t, "f"))
		got := plain(m)
		if !strings.Contains(got, want.status) || !strings.Contains(got, want.key) || !strings.Contains(got, want.count) {
			t.Errorf("want %+v in:\n%s", want, got)
		}
	}
	m.Update(pressSpecial(t, "f"))
	if strings.Contains(plain(m), "status:") || !strings.Contains(plain(m), "1 All (3)") {
		t.Errorf("status filter should wrap to all:\n%s", plain(m))
	}

	// Works on single target tab too.
	m.Update(pressSpecial(t, "2"))
	m.Update(pressSpecial(t, "f"))
	if !strings.Contains(plain(m), "2 openrouter (1/2)") || strings.Contains(plain(m), "beta-key") {
		t.Errorf("single target tab should filter to active only:\n%s", plain(m))
	}
	m.Update(pressSpecial(t, "1"))
	for m.statusFilter != "" {
		m.Update(pressSpecial(t, "f"))
	}

	// Cycle findings filter: all -> any -> medium+ -> high -> all.
	m.Update(pressSpecial(t, "F")) // any
	if !strings.Contains(plain(m), "findings: any") || !strings.Contains(plain(m), "1 All (3/3)") {
		t.Errorf("findings: any should match all 3 keys:\n%s", plain(m))
	}
	m.Update(pressSpecial(t, "F")) // medium+
	got := plain(m)
	if !strings.Contains(got, "findings: medium+") || !strings.Contains(got, "1 All (2/3)") || strings.Contains(got, "alpha-key") {
		t.Errorf("findings: medium+ should exclude low-only alpha-key:\n%s", got)
	}
	m.Update(pressSpecial(t, "F")) // high
	got = plain(m)
	if !strings.Contains(got, "findings: high") || !strings.Contains(got, "1 All (1/3)") || !strings.Contains(got, "beta-key") {
		t.Errorf("findings: high should match only beta-key:\n%s", got)
	}
	m.Update(pressSpecial(t, "F")) // all
	if strings.Contains(plain(m), "findings:") {
		t.Errorf("findings filter should wrap to all:\n%s", plain(m))
	}
}

func TestSortModesAndStability(t *testing.T) {
	m, _, _ := filterFixture()
	if !strings.Contains(plain(m), "sort: default") {
		t.Errorf("initial header should show sort: default:\n%s", plain(m))
	}

	// Cycle: default -> name -> last used -> findings -> limit/usage -> default.
	m.Update(pressSpecial(t, "s")) // name
	if !strings.Contains(plain(m), "sort: name") {
		t.Errorf("expected sort: name")
	}
	keys, _ := m.visibleKeys(-1)
	if keys[0].key.Name != "alpha-key" || keys[1].key.Name != "beta-key" || keys[2].key.Name != "gamma-key" {
		t.Errorf("sort name order = %v, %v, %v", keys[0].key.Name, keys[1].key.Name, keys[2].key.Name)
	}

	m.Update(pressSpecial(t, "s")) // last used (newest first, nil last)
	if !strings.Contains(plain(m), "sort: last used") {
		t.Errorf("expected sort: last used")
	}
	keys, _ = m.visibleKeys(-1)
	if keys[0].key.Name != "alpha-key" || keys[1].key.Name != "beta-key" || keys[2].key.Name != "gamma-key" {
		t.Errorf("sort last used order = %v, %v, %v", keys[0].key.Name, keys[1].key.Name, keys[2].key.Name)
	}

	m.Update(pressSpecial(t, "s")) // findings (worst first: high > medium > low)
	if !strings.Contains(plain(m), "sort: findings") {
		t.Errorf("expected sort: findings")
	}
	keys, _ = m.visibleKeys(-1)
	if keys[0].key.Name != "beta-key" || keys[1].key.Name != "gamma-key" || keys[2].key.Name != "alpha-key" {
		t.Errorf("sort findings order = %v, %v, %v", keys[0].key.Name, keys[1].key.Name, keys[2].key.Name)
	}

	m.Update(pressSpecial(t, "s")) // limit/usage (highest usage first, nil last)
	if !strings.Contains(plain(m), "sort: limit/usage") {
		t.Errorf("expected sort: limit/usage")
	}
	keys, _ = m.visibleKeys(-1)
	if keys[0].key.Name != "beta-key" || keys[1].key.Name != "alpha-key" || keys[2].key.Name != "gamma-key" {
		t.Errorf("sort limit/usage order = %v, %v, %v", keys[0].key.Name, keys[1].key.Name, keys[2].key.Name)
	}

	m.Update(pressSpecial(t, "s")) // back to default
	if !strings.Contains(plain(m), "sort: default") {
		t.Errorf("expected sort: default")
	}

	// Stability on ties: two keys with identical sort key preserve input order.
	tied := []keyRef{
		{key: model.AuditedKey{Key: model.Key{Name: "same", ID: "first"}}},
		{key: model.AuditedKey{Key: model.Key{Name: "SAME", ID: "second"}}},
	}
	sortKeys(tied, sortName)
	if tied[0].key.ID != "first" || tied[1].key.ID != "second" {
		t.Errorf("sortName was not stable: %+v", tied)
	}
}

func TestFilterSurvivesRefreshAndKeepsOrClampsSelection(t *testing.T) {
	f := newFakes(t)
	f.router.Keys["ws-a"] = []string{"or-keep-EXAMPLE", "or-second-EXAMPLE"}
	m := New(context.Background(), f.config())
	start(t, m)

	// Search for "or-" and move cursor to the second row.
	m.Update(pressSpecial(t, "/"))
	typeText(t, m, "or-")
	m.Update(pressSpecial(t, "enter"))
	m.Update(pressSpecial(t, "s")) // sort: name
	m.table.SetCursor(1)

	// Refresh with both keys still matching: cursor stays at row 1.
	f.clock = f.clock.Add(DefaultCooldown + time.Second)
	send(t, m, pressSpecial(t, "R"))
	if m.table.Cursor() != 1 {
		t.Errorf("cursor = %d, want 1 preserved across refresh", m.table.Cursor())
	}

	// Advance clock past cooldown and remove the second key before refresh:
	// cursor clamps to 0.
	f.clock = f.clock.Add(DefaultCooldown + time.Second)
	f.router.Keys["ws-a"] = []string{"or-keep-EXAMPLE"}
	send(t, m, pressSpecial(t, "R"))

	if m.searchQuery() != "or-" || m.sortMode != sortName {
		t.Errorf("search/sort did not survive refresh: query=%q sort=%v", m.searchQuery(), m.sortMode)
	}
	got := plain(m)
	if strings.Contains(got, "or-second-EXAMPLE") || !strings.Contains(got, "or-keep-EXAMPLE") {
		t.Errorf("refreshed table should drop vanished key:\n%s", got)
	}
	if m.table.Cursor() != 0 {
		t.Errorf("cursor = %d, want 0 after list shrank", m.table.Cursor())
	}
}

func TestSearchPasteAndSanitization(t *testing.T) {
	m, _, _ := filterFixture()
	m.Update(pressSpecial(t, "/"))

	// PasteMsg narrows the table live.
	m.Update(tea.PasteMsg{Content: "beta"})
	if m.searchQuery() != "beta" || len(m.table.Rows()) != 1 {
		t.Fatalf("PasteMsg should filter to beta-key, got query=%q rows=%d", m.searchQuery(), len(m.table.Rows()))
	}

	// Hostile PasteMsg is sanitized before entering the view.
	m.searchInput.SetValue("")
	m.Update(tea.PasteMsg{Content: "bad\x1b]0;pwned\x07\u202e\x1b[31mtext"})
	out := m.View().Content
	for i, r := range out {
		if r == 0x1b && !sgr.MatchString(out[i:]) {
			t.Fatalf("non-SGR escape in search view at %d: %q", i, out[i:min(i+20, len(out))])
		}
	}
	for _, r := range ansi.Strip(out) {
		if (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) || r == 0x202e {
			t.Fatalf("control or bidi rune %U in search view", r)
		}
	}
}
