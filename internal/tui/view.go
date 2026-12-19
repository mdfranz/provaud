package tui

import (
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/table"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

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
	var b strings.Builder
	b.WriteString(titleStyle.Render("provaud") + helpStyle.Render("  read-only key viewer") + "\n")
	b.WriteString(m.tabs() + "\n\n")
	b.WriteString(m.body())
	b.WriteString("\n")
	if m.notice != "" {
		b.WriteString(noticeStyle.Render(clean(m.notice)) + "\n")
	}
	b.WriteString(helpStyle.Render("tab/1-9 switch · up/down move · r refresh · R refresh all · q quit · ~ last use inferred or carried forward"))
	v := tea.NewView(b.String())
	v.AltScreen = true
	return v
}

func (m *Model) tabs() string {
	labels := make([]string, 0, len(m.states)+1)
	labels = append(labels, fmt.Sprintf("1 All (%d)", m.keyCount(-1)))
	for i, st := range m.states {
		label := fmt.Sprintf("%d %s %s", i+2, clean(st.target.Name), m.indicator(st, i))
		labels = append(labels, label)
	}
	for i, l := range labels {
		if i == m.active {
			labels[i] = activeTab.Render(l)
		} else {
			labels[i] = tabStyle.Render(l)
		}
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, labels...)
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
		return fmt.Sprintf("(%d) ~partial", m.keyCount(idx))
	}
	return fmt.Sprintf("(%d)", m.keyCount(idx))
}

// keyCount counts a target's keys, or every target's for -1.
func (m *Model) keyCount(idx int) int {
	n := 0
	for i, st := range m.states {
		if (idx < 0 || idx == i) && st.report != nil {
			n += len(st.report.Keys)
		}
	}
	return n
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
			return errorStyle.Render("error: "+st.err) + "\n" + helpStyle.Render("press r to retry") + "\n"
		}
	}
	var out strings.Builder
	if m.active == 0 {
		for _, st := range m.states {
			switch st.status {
			case statusLoading:
				fmt.Fprintf(&out, "%s loading %s\n", m.spin.View(), clean(st.target.Name))
			case statusFailed:
				out.WriteString(errorStyle.Render(fmt.Sprintf("%s failed: %s", clean(st.target.Name), st.err)) + "\n")
			}
		}
	}
	if len(m.table.Rows()) == 0 {
		if m.anyLoading() {
			return out.String()
		}
		out.WriteString("no keys\n")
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
	minWindowWidth = 90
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
	// Title, tabs, spacer, header, notice, help.
	m.table.SetHeight(max(3, m.height-7))
}

// refreshRows rebuilds the rows for the active tab, keeping the selection in
// range.
func (m *Model) refreshRows() {
	m.layout()
	cols := m.visibleColumns()
	var rows []table.Row
	for i, st := range m.states {
		if (m.active != 0 && m.active-1 != i) || st.report == nil {
			continue
		}
		for _, k := range st.report.Keys {
			row := make(table.Row, len(cols))
			for j, c := range cols {
				row[j] = c.cell(m, k)
			}
			rows = append(rows, row)
		}
	}
	m.table.SetRows(rows)
	if m.table.Cursor() >= len(rows) {
		m.table.SetCursor(len(rows) - 1)
	}
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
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
