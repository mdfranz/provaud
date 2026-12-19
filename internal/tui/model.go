package tui

import (
	"context"
	"fmt"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/table"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"

	"github.com/mdfranz/provaud/internal/app"
	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
)

// DefaultCooldown is how long after a target finishes before it can be
// refreshed. A refresh is a full audit, which can be dozens of requests.
const DefaultCooldown = 15 * time.Second

// Config is what the UI shows and how it collects it.
type Config struct {
	Targets    []config.Target
	Thresholds model.Thresholds
	// Options carries the logger and test overrides. The viewer keeps no
	// state, so New clears its StateDir and Store.
	Options app.Options
	// Cooldown is the minimum time between refreshes of one target; zero
	// selects DefaultCooldown.
	Cooldown time.Duration
	// Now overrides the clock in tests.
	Now func() time.Time
}

type loadStatus int

const (
	statusLoading loadStatus = iota
	statusReady
	statusFailed
)

// targetState is one target's collection. gen tells a stale result from the
// current one when a refresh overlaps an earlier audit.
type targetState struct {
	target   config.Target
	status   loadStatus
	report   *model.Report
	err      string // already sanitized
	gen      int
	finished time.Time
}

// auditMsg is one target's finished audit.
type auditMsg struct {
	idx, gen int
	report   model.Report
	err      error
}

// Model is the Bubble Tea model. It never writes to the terminal itself and
// never changes provider state.
type Model struct {
	ctx    context.Context
	cancel context.CancelFunc
	cfg    Config
	now    func() time.Time

	states []*targetState
	active int // 0 is the All tab; i is states[i-1]
	table  table.Model
	spin   spinner.Model

	searching      bool
	searchInput    textinput.Model
	statusFilter   string
	findingsFilter findingsFilter
	sortMode       sortMode

	width, height int
	notice        string

	// rowKeys is the key behind each table row, in row order. Anything that
	// reorders or filters the rows must rebuild it in refreshRows.
	rowKeys     []keyRef
	mode        viewMode
	pane        viewport.Model // the open detail or coverage view
	paneHeading string
	detail      keyRef // the key shown in the detail view
}

// New returns a model that has not started collecting: Init does that. The
// context bounds every audit; quitting cancels it.
func New(ctx context.Context, cfg Config) *Model {
	ctx, cancel := context.WithCancel(ctx)
	cfg.Options.StateDir, cfg.Options.Store = "", nil
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = DefaultCooldown
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	ti := textinput.New()
	ti.Prompt = "/ "
	ti.Placeholder = "search keys (esc clears, enter keeps)"
	ti.CharLimit = 200
	m := &Model{
		ctx: ctx, cancel: cancel, cfg: cfg, now: now,
		table:       table.New(table.WithFocused(true)),
		pane:        newPane(),
		spin:        spinner.New(spinner.WithSpinner(spinner.Dot)),
		searchInput: ti,
		width:       100,
		height:      30,
	}
	for _, t := range cfg.Targets {
		m.states = append(m.states, &targetState{target: t, status: statusLoading, gen: 1})
	}
	m.layout()
	return m
}

// Init starts every target's audit at once; one target's failure never holds
// up another.
func (m *Model) Init() tea.Cmd {
	cmds := []tea.Cmd{m.spin.Tick}
	for i, st := range m.states {
		cmds = append(cmds, m.auditCmd(i, st.gen))
	}
	return tea.Batch(cmds...)
}

func (m *Model) auditCmd(idx, gen int) tea.Cmd {
	t := m.states[idx].target
	ctx, th, o := m.ctx, m.cfg.Thresholds, m.cfg.Options
	return func() tea.Msg {
		report, err := app.AuditTarget(ctx, t, th, o)
		return auditMsg{idx: idx, gen: gen, report: report, err: err}
	}
}

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.refreshRows()
		m.renderPane()
		return m, nil
	case spinner.TickMsg:
		if !m.anyLoading() {
			return m, nil // stops ticking until a refresh starts it again
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case auditMsg:
		m.finish(msg)
		return m, nil
	case tea.KeyPressMsg:
		return m.key(msg)
	default:
		if m.searching {
			prev := m.searchInput.Value()
			var cmd tea.Cmd
			m.searchInput, cmd = m.searchInput.Update(msg)
			if v := m.searchInput.Value(); clean(v) != v {
				m.searchInput.SetValue(clean(v))
			}
			if m.searchInput.Value() != prev {
				m.refreshRows()
				m.table.GotoTop()
			}
			return m, cmd
		}
	}
	return m, nil
}

func (m *Model) finish(msg auditMsg) {
	if msg.idx < 0 || msg.idx >= len(m.states) {
		return
	}
	st := m.states[msg.idx]
	if msg.gen != st.gen {
		return // an older audit finishing after a newer one started
	}
	st.finished = m.now()
	if msg.err != nil {
		st.status, st.report, st.err = statusFailed, nil, cleanError(msg.err.Error())
		if log := m.cfg.Options.Log; log != nil {
			log.Error("target audit failed", "target", st.target.Name, "provider", st.target.Provider, "error", msg.err.Error())
		}
	} else {
		report := msg.report
		st.status, st.report, st.err = statusReady, &report, ""
	}
	m.refreshRows()
	m.afterFinish(msg.idx)
}

func (m *Model) key(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if m.searching {
		return m.searchKey(msg)
	}
	if m.mode != modeTable {
		return m.paneKey(msg)
	}
	switch k := msg.String(); k {
	case "enter", "d":
		m.openDetail()
		return m, nil
	case "c":
		m.openCoverage()
		return m, nil
	case "q", "ctrl+c":
		m.cancel()
		return m, tea.Quit
	case "/":
		m.searching = true
		cmd := m.searchInput.Focus()
		m.refreshRows()
		return m, cmd
	case "esc":
		if m.searchInput.Value() != "" {
			m.searchInput.SetValue("")
			m.refreshRows()
			m.table.GotoTop()
		}
		return m, nil
	case "f":
		m.cycleStatusFilter()
		m.refreshRows()
		m.table.GotoTop()
		return m, nil
	case "F":
		m.findingsFilter = m.findingsFilter.next()
		m.refreshRows()
		m.table.GotoTop()
		return m, nil
	case "s":
		m.sortMode = m.sortMode.next()
		m.refreshRows()
		m.table.GotoTop()
		return m, nil
	case "tab", "right", "l":
		m.selectTab((m.active + 1) % (len(m.states) + 1))
		return m, nil
	case "shift+tab", "left", "h":
		m.selectTab((m.active + len(m.states)) % (len(m.states) + 1))
		return m, nil
	case "r":
		if m.active == 0 {
			return m, m.refresh(m.allIndexes())
		}
		return m, m.refresh([]int{m.active - 1})
	case "R":
		return m, m.refresh(m.allIndexes())
	case "1", "2", "3", "4", "5", "6", "7", "8", "9":
		if n := int(k[0] - '1'); n <= len(m.states) {
			m.selectTab(n)
		}
		return m, nil
	}
	var cmd tea.Cmd
	m.table, cmd = m.table.Update(msg)
	return m, cmd
}

func (m *Model) searchKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		m.cancel()
		return m, tea.Quit
	case "esc":
		m.searching = false
		m.searchInput.SetValue("")
		m.searchInput.Blur()
		m.refreshRows()
		m.table.GotoTop()
		return m, nil
	case "enter":
		m.searching = false
		m.searchInput.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	m.searchInput, cmd = m.searchInput.Update(msg)
	if v := m.searchInput.Value(); clean(v) != v {
		m.searchInput.SetValue(clean(v))
	}
	m.refreshRows()
	m.table.GotoTop()
	return m, cmd
}

func (m *Model) allIndexes() []int {
	idx := make([]int, len(m.states))
	for i := range idx {
		idx[i] = i
	}
	return idx
}

func (m *Model) selectTab(n int) {
	m.active = n
	m.refreshRows()
	if m.mode == modeCoverage {
		m.renderPane()
		m.pane.GotoTop()
	}
	m.table.GotoTop()
}

func (m *Model) anyLoading() bool {
	for _, st := range m.states {
		if st.status == statusLoading {
			return true
		}
	}
	return false
}

// refresh starts a new audit for each target that may be refreshed. One that
// is still loading is left alone, and one that finished within the cooldown is
// skipped, so mashing r cannot multiply requests.
func (m *Model) refresh(idxs []int) tea.Cmd {
	var cmds []tea.Cmd
	var busy, cooling int
	for _, i := range idxs {
		st := m.states[i]
		switch {
		case st.status == statusLoading:
			busy++
		case !st.finished.IsZero() && m.now().Sub(st.finished) < m.cfg.Cooldown:
			cooling++
		default:
			st.status = statusLoading
			st.gen++
			cmds = append(cmds, m.auditCmd(i, st.gen))
		}
	}
	switch {
	case len(cmds) > 0:
		cmds = append(cmds, m.spin.Tick)
		m.refreshRows()
		m.renderPane()
	case busy > 0:
		m.notice = "already refreshing"
	case cooling > 0:
		m.notice = fmt.Sprintf("refreshed less than %s ago; wait before refreshing again", m.cfg.Cooldown.Round(time.Second))
	}
	return tea.Batch(cmds...)
}
