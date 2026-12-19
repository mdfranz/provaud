package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/mdfranz/provaud/internal/model"
)

// viewMode is what fills the window below the tabs.
type viewMode int

const (
	modeTable    viewMode = iota
	modeDetail            // one key's full record and findings
	modeCoverage          // what the active tab's credential could and could not see
)

// keyRef is a key and the target it came from, which its owner and creator
// are resolved against.
type keyRef struct {
	state int // index into Model.states
	key   model.AuditedKey
}

// openDetail shows the key under the table cursor, if there is one.
func (m *Model) openDetail() {
	c := m.table.Cursor()
	if c < 0 || c >= len(m.rowKeys) {
		return
	}
	m.detail = m.rowKeys[c]
	m.mode = modeDetail
	m.renderPane()
	m.pane.GotoTop()
}

func (m *Model) openCoverage() {
	m.mode = modeCoverage
	m.renderPane()
	m.pane.GotoTop()
}

func (m *Model) closePane() {
	m.mode = modeTable
	m.refreshRows()
}

// paneKey handles keys while a detail or coverage view is open. The table's
// selection is untouched, so esc returns to the same row.
func (m *Model) paneKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch k := msg.String(); k {
	case "q", "ctrl+c":
		m.cancel()
		return m, tea.Quit
	case "esc", "backspace":
		m.closePane()
		return m, nil
	case "enter", "d":
		if m.mode == modeDetail {
			m.closePane()
		}
		return m, nil
	case "c":
		if m.mode == modeCoverage {
			m.closePane()
		} else {
			m.openCoverage()
		}
		return m, nil
	case "r":
		switch {
		case m.mode == modeDetail:
			return m, m.refresh([]int{m.detail.state}) // the key's own target
		case m.active != 0:
			return m, m.refresh([]int{m.active - 1})
		}
		return m, m.refresh(m.allIndexes())
	case "R":
		return m, m.refresh(m.allIndexes())
	case "tab", "shift+tab", "1", "2", "3", "4", "5", "6", "7", "8", "9":
		if m.mode == modeDetail {
			return m, nil // the key belongs to one target; close it to switch
		}
	}
	if m.mode == modeCoverage {
		switch k := msg.String(); k {
		case "tab":
			m.selectTab((m.active + 1) % (len(m.states) + 1))
			return m, nil
		case "shift+tab":
			m.selectTab((m.active + len(m.states)) % (len(m.states) + 1))
			return m, nil
		case "1", "2", "3", "4", "5", "6", "7", "8", "9":
			if n := int(k[0] - '1'); n <= len(m.states) {
				m.selectTab(n)
			}
			return m, nil
		}
	}
	var cmd tea.Cmd
	m.pane, cmd = m.pane.Update(msg)
	return m, cmd
}

// afterFinish keeps an open view honest when a target's audit finishes: the
// coverage view re-renders, and a detail whose key is gone closes.
func (m *Model) afterFinish(idx int) {
	switch m.mode {
	case modeCoverage:
		m.renderPane()
	case modeDetail:
		if m.detail.state != idx {
			return
		}
		st := m.states[idx]
		if st.report != nil {
			for _, k := range st.report.Keys {
				if k.ID == m.detail.key.ID {
					m.detail.key = k
					m.renderPane()
					return
				}
			}
		}
		m.mode = modeTable
		m.refreshRows()
		m.notice = "that key is no longer listed"
	}
}

// paneHeight is the lines the viewport gets: the window less the title, the
// tab lines, the spacer, the pane heading, a notice and the help line.
func (m *Model) paneHeight() int {
	return max(3, m.height-len(m.tabLines())-5)
}

// renderPane rebuilds the open view's content for the current window.
func (m *Model) renderPane() {
	var heading, body string
	switch m.mode {
	case modeDetail:
		heading, body = m.detailContent()
	case modeCoverage:
		heading, body = m.coverageContent()
	default:
		return
	}
	m.paneHeading = heading
	m.pane.SetWidth(m.width)
	m.pane.SetHeight(m.paneHeight())
	// Wrap here, so no line is wider than the window and a long value can never
	// be hidden off the right edge.
	m.pane.SetContent(lipgloss.NewStyle().Width(m.width).Render(body))
}

// paneView is the whole screen while a detail or coverage view is open.
func (m *Model) paneView() tea.View {
	var b strings.Builder
	b.WriteString(titleStyle.Render("provaud") + helpStyle.Render("  read-only key viewer") + "\n")
	b.WriteString(strings.Join(m.tabLines(), "\n") + "\n\n")
	b.WriteString(m.fit(titleStyle.Render(m.paneHeading)) + "\n")
	b.WriteString(m.pane.View())
	b.WriteString("\n")
	if m.notice != "" {
		b.WriteString(m.fit(noticeStyle.Render(clean(m.notice))) + "\n")
	}
	help := "esc back · up/down scroll · c coverage · r refresh · q quit"
	if m.mode == modeCoverage {
		help = "esc back · up/down scroll · tab/1-9 switch · c close · r refresh · q quit"
	}
	b.WriteString(m.fit(helpStyle.Render(help)))
	v := tea.NewView(b.String())
	v.AltScreen = true
	return v
}

// lines builds a view's text. Every value goes through clean, so provider
// text never reaches the screen unsanitized.
type lines struct{ b strings.Builder }

func (l *lines) blank() { l.b.WriteString("\n") }

func (l *lines) heading(s string) {
	l.b.WriteString(titleStyle.Render(clean(s)) + "\n")
}

func (l *lines) field(name, value string) {
	if value == "" {
		value = "-"
	}
	fmt.Fprintf(&l.b, "%-14s %s\n", name, clean(value))
}

func (l *lines) text(prefix, s string) {
	fmt.Fprintf(&l.b, "%s%s\n", prefix, clean(s))
}

func (l *lines) finding(f model.Finding) {
	fmt.Fprintf(&l.b, "  [%s] %s: %s\n", clean(string(f.Severity)), clean(f.Check), clean(f.Detail))
}

func (l *lines) String() string { return strings.TrimRight(l.b.String(), "\n") }

// detailContent is the full record of the selected key.
func (m *Model) detailContent() (heading, body string) {
	ref := m.detail
	k := ref.key
	var report *model.Report
	if ref.state >= 0 && ref.state < len(m.states) {
		report = m.states[ref.state].report
	}
	var l lines
	l.field("Name", k.Name)
	l.field("Key ID", k.ID)
	l.field("Target", k.Target+" ("+k.Provider+")")
	if k.OrgID != "" {
		l.field("Organization", k.OrgID)
	}
	l.field("Class", k.Class)
	l.field("Hint", k.Hint)
	l.field("Workspace", named(k.ContainerName, k.ContainerID))
	status := k.Status
	if k.Disabled {
		status += " (disabled)"
	}
	l.field("Status", status)
	l.blank()
	l.field("Created", m.when(k.CreatedAt, false))
	l.field("Created by", principalName(report, k.CreatedBy, k.CreatedByType))
	l.field("Owner", principalName(report, k.OwnerID, k.OwnerType))
	l.field("Last used", m.lastUsedDetail(k.Key))
	l.field("Expires", m.expiry(k.ExpiresAt))
	l.blank()
	l.field("Spend limit", spendLimit(k.Key))
	l.field("Usage", money(k.UsageUSD, "not reported"))
	if k.BYOKUsageUSD != nil {
		l.field("BYOK usage", money(k.BYOKUsageUSD, ""))
	}
	l.field("Tags", strings.Join(k.Tags, ", "))
	l.blank()
	l.heading(fmt.Sprintf("Findings (%d)", len(k.Findings)))
	if len(k.Findings) == 0 {
		l.text("  ", "none")
	}
	for _, f := range k.Findings {
		l.finding(f)
	}
	return "Key: " + clean(k.Name), l.String()
}

// coverageContent says what the active tab's credential could and could not
// see. On the All tab it has a section per target.
func (m *Model) coverageContent() (heading, body string) {
	var l lines
	scope := "All targets"
	if m.active > 0 {
		scope = clean(m.states[m.active-1].target.Name)
	}
	for i, st := range m.states {
		if m.active != 0 && m.active-1 != i {
			continue
		}
		if m.active == 0 && i > 0 {
			l.blank()
		}
		l.heading(fmt.Sprintf("%s (%s)", st.target.Name, st.target.Provider))
		switch st.status {
		case statusLoading:
			l.text("  ", "loading")
			continue
		case statusFailed:
			l.text("  ", "error: "+st.err)
			continue
		}
		m.coverageSection(&l, st.report)
	}
	return "Coverage: " + scope, l.String()
}

func (m *Model) coverageSection(l *lines, r *model.Report) {
	if r.OrgID != "" {
		l.field("Organization", r.OrgID)
	}
	cov := r.Coverage
	if cov.Partial {
		l.field("Coverage", "partial: "+cov.Reason)
	} else {
		l.field("Coverage", "complete")
	}
	l.field("Workspaces", fmt.Sprintf("%d covered", len(cov.WorkspaceIDs)))
	l.field("Collected", m.when(r.GeneratedAt, true))
	l.blank()
	l.heading("Gaps (what this credential can never show)")
	if len(cov.Gaps) == 0 {
		l.text("  ", "none")
	}
	for _, g := range cov.Gaps {
		l.text("  - ", g)
	}
	l.blank()
	l.heading("Organization findings")
	if len(r.OrgFindings) == 0 {
		l.text("  ", "none")
	}
	for _, f := range r.OrgFindings {
		l.finding(f)
	}
	l.blank()
	l.heading("Posture")
	if r.Posture == nil {
		l.text("  ", "not reported for this provider")
		return
	}
	p := r.Posture
	l.field("Credential", p.CredentialType)
	l.field("Read-only", yesNo(p.CredentialReadOnly))
	switch {
	case p.AuditLogEnabled == nil:
		l.field("Audit log", "could not be determined")
	default:
		l.field("Audit log", map[bool]string{true: "enabled", false: "disabled"}[*p.AuditLogEnabled])
	}
	for _, f := range p.Findings {
		l.finding(f)
	}
}

// principalName resolves a creator or owner ID against the report's
// principals, falling back to the raw ID the provider gave.
func principalName(r *model.Report, id, typ string) string {
	if id == "" {
		return ""
	}
	if r != nil {
		for _, p := range r.Principals {
			if p.ID != id {
				continue
			}
			var parts []string
			if p.Name != "" {
				parts = append(parts, p.Name)
			}
			if p.Email != "" {
				parts = append(parts, "<"+p.Email+">")
			}
			who := strings.Join(parts, " ")
			if who == "" {
				return id
			}
			return who + " (" + id + ")"
		}
	}
	if typ != "" {
		return id + " (" + typ + ")"
	}
	return id
}

func named(name, id string) string {
	switch {
	case name != "" && id != "":
		return name + " (" + id + ")"
	case name != "":
		return name
	}
	return id
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func money(v *float64, none string) string {
	if v == nil {
		return none
	}
	return fmt.Sprintf("$%.2f", *v)
}

func spendLimit(k model.Key) string {
	if k.SpendLimitUSD == nil {
		return "none"
	}
	out := fmt.Sprintf("$%.2f", *k.SpendLimitUSD)
	if k.LimitReset != "" {
		out += " " + k.LimitReset
	}
	if k.LimitHasBYOK {
		out += " (includes BYOK)"
	}
	return out
}

// when formats a timestamp with how long ago it was, or how far away.
func (m *Model) when(t time.Time, withTime bool) string {
	if t.IsZero() {
		return ""
	}
	layout := "2006-01-02"
	if withTime {
		layout = "2006-01-02 15:04 MST"
	}
	return t.UTC().Format(layout) + " (" + relative(m.now().Sub(t)) + ")"
}

func relative(d time.Duration) string {
	future := d < 0
	if future {
		d = -d
	}
	days := int(d / (24 * time.Hour))
	var s string
	switch {
	case days >= 1:
		s = fmt.Sprintf("%dd", days)
	case d >= time.Hour:
		s = fmt.Sprintf("%dh", int(d/time.Hour))
	default:
		s = "under 1h"
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

func (m *Model) expiry(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return m.when(*t, false)
}

// lastUsedDetail adds the provenance the table's "~" stands for.
func (m *Model) lastUsedDetail(k model.Key) string {
	if k.LastUsedAt == nil {
		if k.LastUsedSource == model.LastUsedUnavailable {
			return "unavailable from this provider"
		}
		return "never"
	}
	src := map[string]string{
		model.LastUsedDirect:         "reported by the provider",
		model.LastUsedInferred:       "inferred from usage",
		model.LastUsedCarriedForward: "kept from an earlier snapshot",
	}[k.LastUsedSource]
	out := m.when(*k.LastUsedAt, true)
	if src != "" {
		out += ", " + src
	}
	return out
}

func newPane() viewport.Model { return viewport.New() }
