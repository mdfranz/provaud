package tui

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
	"github.com/mdfranz/provaud/internal/testanthropic"
	"github.com/mdfranz/provaud/internal/testrouter"
)

var testNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// fakes is a router and an Anthropic server with one placeholder key each.
type fakes struct {
	router *testrouter.Server
	ant    *testanthropic.Server
	// antKey is the Anthropic credential the app will send; anything but
	// testanthropic.Key makes that target fail with a 401.
	antKey string
	clock  time.Time
}

func newFakes(t *testing.T) *fakes {
	t.Helper()
	f := &fakes{router: testrouter.New(t), ant: testanthropic.New(t), antKey: testanthropic.Key, clock: testNow}
	f.router.Workspaces = []string{"ws-a"}
	f.router.Keys["ws-a"] = []string{"or-key-EXAMPLE"}
	f.ant.OrgID = "org_EXAMPLE"
	f.ant.Keys = []map[string]any{{
		"id": "key_EXAMPLE", "name": "ant-key-EXAMPLE", "status": "active", "created_at": "2026-11-20T00:00:00Z",
		"expires_at": "2027-06-01T00:00:00Z", "partial_key_hint": "example-hint", "principal": nil,
		"created_by": map[string]any{"type": "user", "id": "user_EXAMPLE"},
		"scope":      map[string]any{"type": "workspace", "workspace_id": "wrkspc_EXAMPLE"},
	}}
	return f
}

func (f *fakes) config() Config {
	getenv := func(k string) string {
		switch k {
		case config.OpenRouterKeyVar:
			return testrouter.Key
		case config.AnthropicKeyVar:
			return f.antKey
		}
		return ""
	}
	return Config{
		Targets:    []config.Target{config.OpenRouter(), config.Anthropic()},
		Thresholds: model.Thresholds{StaleDays: 30, MaxAgeDays: 90, ExpiryDays: 14},
		Options: app.Options{
			Getenv:     getenv,
			Now:        func() time.Time { return testNow },
			OpenRouter: openrouter.Options{BaseURL: f.router.URL},
			Anthropic:  anthropic.Options{BaseURL: f.ant.URL, Sleep: func(context.Context, time.Duration) error { return nil }},
		},
		Now: func() time.Time { return f.clock },
	}
}

// run feeds msg to the model and then every audit result it asks for. Spinner
// ticks are delivered but not re-armed, so nothing waits on a timer.
func send(t *testing.T, m *Model, msg tea.Msg) {
	t.Helper()
	_, cmd := m.Update(msg)
	exec(t, m, cmd)
}

func exec(t *testing.T, m *Model, cmd tea.Cmd) {
	t.Helper()
	if cmd == nil {
		return
	}
	switch out := cmd().(type) {
	case tea.BatchMsg:
		for _, c := range out {
			exec(t, m, c)
		}
	case auditMsg:
		m.Update(out)
	case spinner.TickMsg:
		m.spin, _ = m.spin.Update(out)
	}
}

func start(t *testing.T, m *Model) {
	t.Helper()
	exec(t, m, m.Init())
}

func press(t *testing.T, s string) tea.KeyPressMsg {
	t.Helper()
	var k tea.Key
	switch s {
	case "tab":
		k = tea.Key{Code: tea.KeyTab}
	case "shift+tab":
		k = tea.Key{Code: tea.KeyTab, Mod: tea.ModShift}
	case "ctrl+c":
		k = tea.Key{Code: 'c', Mod: tea.ModCtrl}
	default:
		k = tea.Key{Code: []rune(s)[0], Text: s}
	}
	msg := tea.KeyPressMsg(k)
	if msg.String() != s {
		t.Fatalf("key %q reads as %q", s, msg.String())
	}
	return msg
}

func plain(m *Model) string { return ansi.Strip(m.View().Content) }

func TestLoadsEveryTargetAndShowsKeys(t *testing.T) {
	f := newFakes(t)
	m := New(context.Background(), f.config())
	if !strings.Contains(plain(m), "loading") {
		t.Errorf("before any audit finishes the tabs show a spinner:\n%s", plain(m))
	}
	start(t, m)

	got := plain(m)
	for _, want := range []string{"1 All (2)", "2 openrouter (1)", "3 anthropic (1)", "or-key-EXAMPLE", "ant-key-EXAMPLE", "TARGET"} {
		if !strings.Contains(got, want) {
			t.Errorf("All tab missing %q:\n%s", want, got)
		}
	}

	send(t, m, press(t, "3"))
	got = plain(m)
	if !strings.Contains(got, "ant-key-EXAMPLE") || strings.Contains(got, "or-key-EXAMPLE") || strings.Contains(got, "TARGET") {
		t.Errorf("anthropic tab should show only its own keys and no TARGET column:\n%s", got)
	}
}

func TestOneFailingTargetDoesNotBlockTheOthers(t *testing.T) {
	f := newFakes(t)
	f.antKey = "wrong-key-EXAMPLE"
	m := New(context.Background(), f.config())
	start(t, m)

	got := plain(m)
	if !strings.Contains(got, "or-key-EXAMPLE") || !strings.Contains(got, "3 anthropic !") || !strings.Contains(got, "anthropic failed") {
		t.Errorf("All tab should show the router key and the anthropic failure:\n%s", got)
	}
	send(t, m, press(t, "3"))
	if got := plain(m); !strings.Contains(got, "error:") || !strings.Contains(got, "press r to retry") {
		t.Errorf("failed tab should show its error:\n%s", got)
	}
	if strings.Contains(plain(m), "wrong-key-EXAMPLE") {
		t.Error("the credential must never be displayed")
	}
}

func TestTabKeys(t *testing.T) {
	f := newFakes(t)
	m := New(context.Background(), f.config())
	start(t, m)
	for _, step := range []struct {
		key  string
		want int
	}{{"tab", 1}, {"tab", 2}, {"tab", 0}, {"shift+tab", 2}, {"1", 0}, {"2", 1}, {"9", 1}} {
		send(t, m, press(t, step.key))
		if m.active != step.want {
			t.Fatalf("after %q active tab is %d, want %d", step.key, m.active, step.want)
		}
	}
}

func TestRefreshGuardAndCooldown(t *testing.T) {
	f := newFakes(t)
	m := New(context.Background(), f.config())
	start(t, m)
	before := len(f.router.Requests())

	// Just finished: inside the cooldown.
	send(t, m, press(t, "R"))
	if !strings.Contains(m.notice, "refreshed less than") || len(f.router.Requests()) != before {
		t.Fatalf("refresh inside the cooldown should be refused without requests; notice=%q", m.notice)
	}

	// After the cooldown a refresh starts, and a second press while it is in
	// flight is refused.
	f.clock = f.clock.Add(DefaultCooldown + time.Second)
	_, cmd := m.Update(press(t, "R"))
	if cmd == nil || m.states[0].status != statusLoading || m.states[1].status != statusLoading {
		t.Fatalf("refresh after the cooldown should start both audits")
	}
	_, again := m.Update(press(t, "r"))
	if m.notice != "already refreshing" {
		t.Errorf("notice = %q, want already refreshing", m.notice)
	}
	exec(t, m, again) // nothing to run: the guard issued no audit
	exec(t, m, cmd)
	if m.states[0].status != statusReady || m.states[1].status != statusReady {
		t.Errorf("refresh should finish ready: %v %v", m.states[0].status, m.states[1].status)
	}
	if got := len(f.router.Requests()); got <= before {
		t.Errorf("router requests %d, want more than %d after one refresh", got, before)
	}
}

func TestStaleAuditResultIsIgnored(t *testing.T) {
	f := newFakes(t)
	m := New(context.Background(), f.config())
	m.Update(auditMsg{idx: 0, gen: 99, report: model.Report{Keys: []model.AuditedKey{{Key: model.Key{Name: "stale-EXAMPLE"}}}}})
	if m.states[0].status != statusLoading || m.states[0].report != nil {
		t.Error("a result from another generation must not replace the current state")
	}
	m.Update(auditMsg{idx: 42, gen: 1}) // out of range must not panic
}

func TestQuitCancelsInFlightAudits(t *testing.T) {
	f := newFakes(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := New(ctx, f.config())
	_, cmd := m.Update(press(t, "q"))
	if cmd == nil {
		t.Fatal("q should quit")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Errorf("q returned %T, want tea.QuitMsg", cmd())
	}
	if m.ctx.Err() == nil {
		t.Error("quitting must cancel the context in-flight audits use")
	}
	if ctx.Err() != nil {
		t.Error("quitting must not cancel the caller's context")
	}
}

func TestViewerKeepsNoState(t *testing.T) {
	cfg := newFakes(t).config()
	cfg.Options.StateDir = "/should/not/be/used"
	m := New(context.Background(), cfg)
	if m.cfg.Options.StateDir != "" || m.cfg.Options.Store != nil {
		t.Errorf("the viewer must clear StateDir and Store: %+v", m.cfg.Options)
	}
}

// hostile builds a report whose every provider-supplied string tries to
// control the terminal.
func hostile(marker string) (model.Report, string) {
	bad := func(s string) string {
		if marker != "" {
			return s
		}
		return "x"
	}
	osc := bad("\x1b]0;pwned\x07")
	csi := bad("\x1b[2J\x1b[31m")
	bidi := bad("a\u202eb\u2066c")
	nl := bad("one\ntwo\r\x00three")
	c1 := bad("\u009b31m\u0085")
	key := model.AuditedKey{
		Key: model.Key{
			Target: osc + "tgt", Name: csi + "name" + nl, Hint: bidi + "hint", ContainerName: c1 + "proj",
			Status: osc + "active", Tags: []string{csi},
		},
		Findings: []model.Finding{{Check: "stale", Severity: model.Severity(osc + "high"), Detail: csi}},
	}
	return model.Report{Keys: []model.AuditedKey{key}}, osc + csi + bidi + nl + c1
}

var sgr = regexp.MustCompile(`^\x1b\[[0-9;:]*m`)

func TestProviderStringsAreSanitized(t *testing.T) {
	render := func(marker string) string {
		report, errText := hostile(marker)
		m := New(context.Background(), Config{Targets: []config.Target{{Name: "bad\x1b]0;pwned\x07name", Provider: "openrouter"}}})
		m.Update(auditMsg{idx: 0, gen: 1, report: report})
		out := m.View().Content
		m.active = 1
		m.refreshRows()
		out += m.View().Content
		m.states[0].status = statusReady
		m.Update(auditMsg{idx: 0, gen: m.states[0].gen, err: errors.New("provider said: " + errText)})
		m.active = 0
		out += m.View().Content
		m.active = 1
		return out + m.View().Content
	}
	got := render("hostile")

	// Every escape in the output is one of the viewer's own styling
	// sequences: well-formed SGR, never an OSC, cursor or screen command.
	for i, r := range got {
		if r == 0x1b && !sgr.MatchString(got[i:]) {
			t.Fatalf("a non-SGR escape reached the screen at byte %d: %q", i, got[i:min(i+20, len(got))])
		}
	}
	for _, r := range ansi.Strip(got) {
		if (r < 0x20 && r != '\n') || (r >= 0x7f && r <= 0x9f) || r == 0x202e || r == 0x2066 {
			t.Fatalf("control or bidi character %U reached the screen", r)
		}
	}
	// And it is exactly as many escapes as the same view with benign data, so
	// none of the hostile ones got through disguised as styling.
	if a, b := strings.Count(got, "\x1b"), strings.Count(render(""), "\x1b"); a != b {
		t.Errorf("hostile data produced %d escapes, benign data %d", a, b)
	}
}

func TestTableShowsKeyAge(t *testing.T) {
	m := twoTargets(t) // example-key was created 20 days before testNow; second-key too
	got := plain(m)
	if !strings.Contains(got, "AGE") || strings.Count(got, "20d") < 2 {
		t.Errorf("the All tab should show an AGE column with each key's age:\n%s", got)
	}
	if h := strings.Index(got, "STATUS"); h < 0 || strings.Index(got, "AGE") < h || strings.Index(got, "LAST USED") < strings.Index(got, "AGE") {
		t.Errorf("AGE belongs between STATUS and LAST USED:\n%s", got)
	}
	send(t, m, press(t, "2"))
	if got := plain(m); !strings.Contains(got, "AGE") || !strings.Contains(got, "20d") {
		t.Errorf("a target tab should show AGE too:\n%s", got)
	}
	var k model.Key
	if m.age(k) != "-" {
		t.Errorf("a key with no creation time should show -, got %q", m.age(k))
	}
	k.CreatedAt = testNow.Add(time.Hour) // clock skew: created in the future
	if m.age(k) != "0d" {
		t.Errorf("a future creation time should show 0d, got %q", m.age(k))
	}
}

func TestTableFitsEveryWindowWidth(t *testing.T) {
	f := newFakes(t)
	m := New(context.Background(), f.config())
	start(t, m)
	for _, tab := range []string{"1", "2"} {
		send(t, m, press(t, tab))
		for width := 50; width <= 220; width += 10 {
			m.Update(tea.WindowSizeMsg{Width: width, Height: 30})
			for _, line := range strings.Split(plain(m), "\n") {
				if w := ansi.StringWidth(line); w > width {
					t.Fatalf("tab %s width %d: line is %d wide: %q", tab, width, w, line)
				}
			}
			if width < minWindowWidth && !strings.Contains(plain(m), "too narrow") {
				t.Errorf("width %d should say the window is too narrow", width)
			}
			if width >= 120 {
				if got := plain(m); !strings.Contains(got, "or-key-EXAMPLE") && tab == "2" {
					t.Errorf("width %d should show the whole key name:\n%s", width, got)
				}
			}
		}
	}
}

func lineCount(m *Model) int { return strings.Count(plain(m), "\n") + 1 }

// Banners above the All tab's table, extra tab lines and long errors must not
// push the table's header or the help line off a short window.
func TestViewFitsTheWindowHeight(t *testing.T) {
	f := newFakes(t)
	f.antKey = "wrong-key-EXAMPLE" // anthropic fails, openrouter loads
	for _, height := range []int{14, 18, 24, 40} {
		m := New(context.Background(), f.config())
		m.Update(tea.WindowSizeMsg{Width: 100, Height: height})
		if n := lineCount(m); n > height {
			t.Errorf("height %d, both targets loading: view is %d lines", height, n)
		}
		start(t, m) // one ready, one failed
		got := plain(m)
		if n := lineCount(m); n > height {
			t.Errorf("height %d, one target failed: view is %d lines:\n%s", height, n, got)
		}
		if !strings.Contains(got, "NAME") || !strings.Contains(got, "or-key-EXAMPLE") || !strings.Contains(got, "q quit") {
			t.Errorf("height %d: header, key and help must stay on screen:\n%s", height, got)
		}
	}
}

func TestManyTargetsWrapTheTabs(t *testing.T) {
	var targets []config.Target
	for i := 0; i < 14; i++ {
		targets = append(targets, config.Target{Name: fmt.Sprintf("example-target-with-a-long-name-%d-and-more", i), Provider: "openrouter"})
	}
	m := New(context.Background(), Config{Targets: targets})
	for _, width := range []int{90, 120} {
		m.Update(tea.WindowSizeMsg{Width: width, Height: 30})
		got := plain(m)
		for _, line := range strings.Split(got, "\n") {
			if w := ansi.StringWidth(line); w > width {
				t.Fatalf("width %d: line is %d wide: %q", width, w, line)
			}
		}
		for i := 1; i <= len(targets)+1; i++ {
			if !strings.Contains(got, fmt.Sprintf("%d ", i)) {
				t.Errorf("width %d: tab %d is missing:\n%s", width, i, got)
			}
		}
		if n := lineCount(m); n > 30 {
			t.Errorf("width %d: view is %d lines in a 30-line window", width, n)
		}
	}
	// One tab wider than the window is cut, not wrapped.
	m.Update(tea.WindowSizeMsg{Width: 90, Height: 30})
	m.states[0].target.Name = strings.Repeat("w", 200)
	for _, line := range m.tabLines() {
		if ansi.StringWidth(line) > 90 {
			t.Errorf("tab line is %d wide", ansi.StringWidth(line))
		}
	}
}

func TestEmptyReportKeepsCursorInRange(t *testing.T) {
	m := New(context.Background(), Config{Targets: []config.Target{{Name: "example", Provider: "openrouter"}}})
	m.Update(auditMsg{idx: 0, gen: 1, report: model.Report{Keys: []model.AuditedKey{{Key: model.Key{Name: "a"}}, {Key: model.Key{Name: "b"}}}}})
	m.table.SetCursor(1)
	m.Update(auditMsg{idx: 0, gen: 1, report: model.Report{}}) // refresh now returns no keys
	if got := plain(m); !strings.Contains(got, "no keys") {
		t.Errorf("empty report should say so:\n%s", got)
	}
	// Keys coming back must have a selection, not the empty table's -1.
	m.states[0].finished = time.Time{}
	m.Update(auditMsg{idx: 0, gen: 1, report: model.Report{Keys: []model.AuditedKey{{Key: model.Key{Name: "a"}}}}})
	if c := m.table.Cursor(); c != 0 || m.table.SelectedRow() == nil {
		t.Errorf("cursor = %d, selected %v after keys return, want 0 and a row", c, m.table.SelectedRow())
	}
}

// With several targets still loading, their banner lines sit above the table:
// the header and help line must stay on screen.
func TestManyBannersKeepTheHeaderOnScreen(t *testing.T) {
	var targets []config.Target
	for i := 0; i < 5; i++ {
		targets = append(targets, config.Target{Name: fmt.Sprintf("example-%d", i), Provider: "openrouter"})
	}
	for _, height := range []int{16, 24, 40} {
		m := New(context.Background(), Config{Targets: targets})
		m.Update(tea.WindowSizeMsg{Width: 120, Height: height})
		keys := []model.AuditedKey{}
		for i := 0; i < 60; i++ {
			keys = append(keys, model.AuditedKey{Key: model.Key{Name: fmt.Sprintf("key-%d", i)}})
		}
		m.Update(auditMsg{idx: 0, gen: 1, report: model.Report{Keys: keys}}) // four targets still loading
		got := plain(m)
		if n := lineCount(m); n > height {
			t.Errorf("height %d: view is %d lines:\n%s", height, n, got)
		}
		if !strings.Contains(got, "NAME") || !strings.Contains(got, "q quit") {
			t.Errorf("height %d: header and help line must stay on screen:\n%s", height, got)
		}
	}
}

// The minimum width must be exactly enough for every fixed column: at it the
// All tab shows all of them, one column narrower it asks for a wider window.
func TestMinimumWidthFitsEveryColumn(t *testing.T) {
	m := twoTargets(t)
	m.Update(tea.WindowSizeMsg{Width: minWindowWidth, Height: 30})
	got := plain(m)
	for _, title := range []string{"TARGET", "NAME", "STATUS", "AGE", "LAST USED", "LIMIT / USAGE", "FINDINGS"} {
		if !strings.Contains(got, title) {
			t.Errorf("at %d columns the %s column is missing:\n%s", minWindowWidth, title, got)
		}
	}
	for _, line := range strings.Split(got, "\n") {
		if w := ansi.StringWidth(line); w > minWindowWidth {
			t.Errorf("line is %d wide at %d columns: %q", w, minWindowWidth, line)
		}
	}
	m.Update(tea.WindowSizeMsg{Width: minWindowWidth - 1, Height: 30})
	if !strings.Contains(plain(m), "too narrow") {
		t.Errorf("one column under the minimum should ask for a wider window")
	}
}
