package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/table"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/sanitize"
)

// maxErrorLen bounds a provider error shown on screen.
const maxErrorLen = 600

// clean is the only way provider-supplied or config-supplied text reaches the
// screen: every table cell, tab label and message goes through it, so control
// and escape characters never get to the terminal.
func clean(s string) string { return sanitize.Text(s, sanitize.MaxLen) }

func cleanError(s string) string { return sanitize.Text(s, maxErrorLen) }

// maxTabName bounds a target name in its tab.
const maxTabName = 24

// fit cuts a line to the window width. Free text (errors, notices, the help
// line) can be wider than the window, and a wrapped line would push the
// table's header off the screen.
func (m *Model) fit(s string) string { return ansi.Truncate(s, m.width, "…") }

var (
	titleStyle  = lipgloss.NewStyle().Bold(true)
	tabStyle    = lipgloss.NewStyle().Padding(0, 1).Faint(true)
	activeTab   = lipgloss.NewStyle().Padding(0, 1).Bold(true).Reverse(true)
	errorStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	noticeStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	helpStyle   = lipgloss.NewStyle().Faint(true)
)

// View implements tea.Model.
func (m *Model) View() tea.View {
	if m.mode != modeTable {
		return m.paneView()
	}
	var b strings.Builder
	header := titleStyle.Render("provaud") + helpStyle.Render("  read-only key viewer") + "  " + helpStyle.Render(m.filterHeader())
	b.WriteString(m.fit(header) + "\n")
	b.WriteString(strings.Join(m.tabLines(), "\n") + "\n")
	b.WriteString(m.searchLine() + "\n")
	b.WriteString(m.body())
	b.WriteString("\n")
	if m.notice != "" {
		b.WriteString(m.fit(noticeStyle.Render(clean(m.notice))) + "\n")
	}
	b.WriteString(m.fit(helpStyle.Render("tab/1-9 tab · enter detail · c cov · / search · f/F filter · s sort · r/R refresh · q quit")))
	v := tea.NewView(b.String())
	v.AltScreen = true
	return v
}

func (m *Model) filterHeader() string {
	parts := []string{"sort: " + m.sortMode.String()}
	if m.statusFilter != "" {
		parts = append(parts, "status: "+clean(m.statusFilter))
	}
	if m.findingsFilter != findingsAll {
		parts = append(parts, "findings: "+m.findingsFilter.String())
	}
	return strings.Join(parts, " · ")
}

func (m *Model) searchLine() string {
	if m.searching {
		return m.fit(m.searchInput.View())
	}
	if q := m.searchQuery(); q != "" {
		return m.fit(helpStyle.Render("search: " + q + " (/ edit · esc clear)"))
	}
	return ""
}

// tabLines lays the tabs out in as many lines as the window needs, so many
// targets (or long names) wrap instead of running off the right edge.
func (m *Model) tabLines() []string {
	labels := make([]string, 0, len(m.states)+1)
	labels = append(labels, fmt.Sprintf("1 All (%s)", m.tabCount(-1)))
	for i, st := range m.states {
		name := sanitize.Text(st.target.Name, maxTabName)
		labels = append(labels, fmt.Sprintf("%d %s %s", i+2, name, m.indicator(st, i)))
	}
	var lines []string
	var line string
	for i, l := range labels {
		if i == m.active {
			l = activeTab.Render(l)
		} else {
			l = tabStyle.Render(l)
		}
		if line != "" && lipgloss.Width(line)+lipgloss.Width(l) > m.width {
			lines = append(lines, line)
			line = ""
		}
		line += l
	}
	lines = append(lines, line)
	for i := range lines {
		lines[i] = m.fit(lines[i]) // one tab wider than the window
	}
	return lines
}

// indicator is a target's state at a glance: loading, failed, partial, or the
// number of keys.
func (m *Model) indicator(st *targetState, idx int) string {
	switch {
	case st.status == statusLoading:
		return m.spin.View()
	case st.status == statusFailed:
		return "!"
	case st.report != nil && st.report.Coverage.Partial:
		return fmt.Sprintf("(%s) ~partial", m.tabCount(idx))
	}
	return fmt.Sprintf("(%s)", m.tabCount(idx))
}

func (m *Model) tabCount(idx int) string {
	matched, total := m.countKeys(idx)
	if m.filtersActive() {
		return fmt.Sprintf("%d/%d", matched, total)
	}
	return fmt.Sprintf("%d", total)
}

func (m *Model) body() string {
	if m.width < minWindowWidth {
		return helpStyle.Render(fmt.Sprintf("window too narrow: need %d columns", minWindowWidth)) + "\n"
	}
	if m.active > 0 {
		st := m.states[m.active-1]
		switch st.status {
		case statusLoading:
			return fmt.Sprintf("%s loading %s\n", m.spin.View(), clean(st.target.Name))
		case statusFailed:
			return errorStyle.Width(m.width).Render("error: "+st.err) + "\n" + helpStyle.Render("press r to retry") + "\n"
		}
	}
	var out strings.Builder
	if m.active == 0 {
		for _, st := range m.states {
			switch st.status {
			case statusLoading:
				out.WriteString(m.fit(fmt.Sprintf("%s loading %s", m.spin.View(), clean(st.target.Name))) + "\n")
			case statusFailed:
				out.WriteString(m.fit(errorStyle.Render(fmt.Sprintf("%s failed: %s", clean(st.target.Name), st.err))) + "\n")
			}
		}
	}
	if len(m.table.Rows()) == 0 {
		if m.anyLoading() {
			return out.String()
		}
		if m.filtersActive() {
			out.WriteString("no matching keys\n")
		} else {
			out.WriteString("no keys\n")
		}
		return out.String()
	}
	out.WriteString(m.table.View())
	out.WriteString("\n")
	return out.String()
}

// column is one table column. flex columns give up width, and then give up
// their place, before NAME is squeezed.
type column struct {
	title string
	width int
	flex  bool
	cell  func(m *Model, k model.AuditedKey) string
}

const (
	minNameWidth  = 24 // below this, flex columns shrink and then drop
	hardNameWidth = 12 // NAME never gets narrower than this
	minFlexWidth  = 8
	cellPadding   = 2
	// minWindowWidth is the narrowest window the All tab's fixed columns fit.
	minWindowWidth = 94
)

// columnDefs lists the columns for the active tab, with NAME first among the
// key's own columns; the TARGET column only appears on the All tab. NAME's
// width is filled in by visibleColumns.
func (m *Model) columnDefs() []column {
	cols := []column{
		{title: "NAME", cell: func(_ *Model, k model.AuditedKey) string { return clean(k.Name) }},
		{title: "HINT", width: 16, flex: true, cell: func(_ *Model, k model.AuditedKey) string { return clean(k.Hint) }},
		{title: "WORKSPACE/PROJECT", width: 18, flex: true, cell: func(_ *Model, k model.AuditedKey) string {
			return clean(firstNonEmpty(k.ContainerName, k.ContainerID))
		}},
		{title: "STATUS", width: 9, cell: func(_ *Model, k model.AuditedKey) string { return clean(k.Status) }},
		{title: "AGE", width: 6, cell: func(m *Model, k model.AuditedKey) string { return m.age(k.Key) }},
		{title: "LAST USED", width: 11, cell: func(m *Model, k model.AuditedKey) string { return m.lastUsed(k.Key) }},
		{title: "LIMIT / USAGE", width: 17, cell: func(_ *Model, k model.AuditedKey) string { return limitUsage(k.Key) }},
		{title: "FINDINGS", width: 10, cell: func(_ *Model, k model.AuditedKey) string { return findings(k.Findings) }},
	}
	if m.active == 0 {
		cols = append([]column{{title: "TARGET", width: 14, cell: func(_ *Model, k model.AuditedKey) string { return clean(k.Target) }}}, cols...)
	}
	return cols
}

// visibleColumns fits the columns to the window: NAME takes what the others
// leave, and while that is under minNameWidth the flex columns shrink to
// minFlexWidth and then drop, rather than clip the right-hand columns.
func (m *Model) visibleColumns() []column {
	cols := m.columnDefs()
	nameAt := func() int {
		used := 0
		for _, c := range cols {
			if c.title != "NAME" {
				used += c.width
			}
			used += cellPadding
		}
		return m.width - used
	}
	for _, shrink := range []bool{true, false} {
		for i := 0; i < len(cols) && nameAt() < minNameWidth; i++ {
			c := &cols[i]
			if !c.flex {
				continue
			}
			if shrink {
				c.width = max(minFlexWidth, c.width-(minNameWidth-nameAt()))
			} else {
				cols = append(cols[:i], cols[i+1:]...)
				i--
			}
		}
	}
	for i := range cols {
		if cols[i].title == "NAME" {
			cols[i].width = max(hardNameWidth, nameAt())
		}
	}
	return cols
}

// layout sizes the table to the window.
func (m *Model) layout() {
	cols := m.visibleColumns()
	tc := make([]table.Column, len(cols))
	for i, c := range cols {
		tc[i] = table.Column{Title: c.title, Width: c.width}
	}
	// Columns change with the tab, so rows go first: the table indexes both.
	m.table.SetRows(nil)
	m.table.SetColumns(tc)
	m.table.SetWidth(m.width)
	m.searchInput.SetWidth(max(10, m.width-4))
	// Title, tabs, spacer, header, notice, help, plus every extra tab line and
	// the loading and failed lines the All tab prints above the table.
	m.table.SetHeight(max(3, m.height-7-(len(m.tabLines())-1)-m.bannerLines()))
}

// bannerLines is how many status lines body prints above the All tab's table:
// one per target that is still loading or failed.
func (m *Model) bannerLines() int {
	if m.active != 0 {
		return 0
	}
	n := 0
	for _, st := range m.states {
		if st.status != statusReady {
			n++
		}
	}
	return n
}

// refreshRows rebuilds the rows for the active tab, keeping the selection in
// range.
func (m *Model) refreshRows() {
	cur := m.table.Cursor() // layout empties the table, which resets it
	m.layout()
	cols := m.visibleColumns()
	refs, _ := m.visibleKeys(m.active - 1)
	rows := make([]table.Row, 0, len(refs))
	m.rowKeys = refs
	for _, ref := range refs {
		row := make(table.Row, len(cols))
		for j, c := range cols {
			row[j] = c.cell(m, ref.key)
		}
		rows = append(rows, row)
	}
	m.table.SetRows(rows)
	// Keep the selected row across a refresh, a resize or closing a view. The
	// table reports -1 for an empty list, which would still be there when keys
	// come back, leaving nothing selected.
	m.table.SetCursor(min(max(cur, 0), max(0, len(rows)-1)))
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// age is how long ago the key was created, in whole days, like the AGE column
// of audit and list. A key with no creation time shows "-".
func (m *Model) age(k model.Key) string {
	if k.CreatedAt.IsZero() {
		return "-"
	}
	return fmt.Sprintf("%dd", max(0, int(m.now().Sub(k.CreatedAt)/(24*time.Hour))))
}

// lastUsed shows how long ago a key was used. A "~" means the provider did
// not report it directly (inferred from usage, or kept from an earlier run).
func (m *Model) lastUsed(k model.Key) string {
	if k.LastUsedAt == nil {
		if k.LastUsedSource == model.LastUsedUnavailable {
			return "unavailable"
		}
		return "never"
	}
	mark := ""
	if k.LastUsedSource == model.LastUsedInferred || k.LastUsedSource == model.LastUsedCarriedForward {
		mark = "~"
	}
	days := int(m.now().Sub(*k.LastUsedAt) / (24 * time.Hour))
	if days < 1 {
		return mark + "today"
	}
	return fmt.Sprintf("%s%dd ago", mark, days)
}

// limitUsage shows the spend limit and the usage against it; "-" is not
// reported and "none" is no limit.
func limitUsage(k model.Key) string {
	limit, usage := "none", "-"
	if k.SpendLimitUSD != nil {
		limit = fmt.Sprintf("$%.2f", *k.SpendLimitUSD)
	}
	if k.UsageUSD != nil {
		usage = fmt.Sprintf("$%.2f", *k.UsageUSD)
	}
	return limit + " / " + usage
}

func findings(f []model.Finding) string {
	if len(f) == 0 {
		return "-"
	}
	worst := f[0].Severity
	for _, x := range f[1:] {
		if x.Severity.Rank() > worst.Rank() {
			worst = x.Severity
		}
	}
	return fmt.Sprintf("%d %s", len(f), clean(string(worst)))
}
