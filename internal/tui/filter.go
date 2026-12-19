package tui

import (
	"cmp"
	"slices"
	"strings"

	"github.com/mdfranz/provaud/internal/model"
)

type findingsFilter int

const (
	findingsAll findingsFilter = iota
	findingsAny
	findingsMediumPlus
	findingsHighOnly
)

func (f findingsFilter) String() string {
	switch f {
	case findingsAny:
		return "any"
	case findingsMediumPlus:
		return "medium+"
	case findingsHighOnly:
		return "high"
	default:
		return "all"
	}
}

func (f findingsFilter) next() findingsFilter {
	return (f + 1) % 4
}

func (f findingsFilter) matches(fs []model.Finding) bool {
	switch f {
	case findingsAny:
		return len(fs) > 0
	case findingsMediumPlus:
		return maxSeverityRank(fs) >= model.Medium.Rank()
	case findingsHighOnly:
		return maxSeverityRank(fs) >= model.High.Rank()
	default:
		return true
	}
}

type sortMode int

const (
	sortDefault sortMode = iota
	sortName
	sortLastUsed
	sortFindings
	sortLimitUsage
)

func (s sortMode) String() string {
	switch s {
	case sortName:
		return "name"
	case sortLastUsed:
		return "last used"
	case sortFindings:
		return "findings"
	case sortLimitUsage:
		return "limit/usage"
	default:
		return "default"
	}
}

func (s sortMode) next() sortMode {
	return (s + 1) % 5
}

func maxSeverityRank(fs []model.Finding) int {
	best := 0
	for _, f := range fs {
		if r := f.Severity.Rank(); r > best {
			best = r
		}
	}
	return best
}

// canonicalStatuses orders normalized statuses for cycling with f.
var canonicalStatuses = []string{
	model.StatusActive,
	model.StatusDisabled,
	model.StatusExpired,
	model.StatusInactive,
	model.StatusArchived,
	model.StatusDeleted,
	model.StatusUnknown,
}

func (m *Model) searchQuery() string {
	return strings.TrimSpace(clean(m.searchInput.Value()))
}

func (m *Model) filtersActive() bool {
	return m.searchQuery() != "" || m.statusFilter != "" || m.findingsFilter != findingsAll
}

// availableStatuses returns the distinct normalized statuses present on the
// active tab's keys, in canonical order (with any non-canonical status
// appended alphabetically).
func (m *Model) availableStatuses() []string {
	present := map[string]bool{}
	tabIdx := m.active - 1
	for i, st := range m.states {
		if (tabIdx >= 0 && tabIdx != i) || st.report == nil {
			continue
		}
		for _, k := range st.report.Keys {
			if k.Status != "" {
				present[k.Status] = true
			}
		}
	}
	if m.statusFilter != "" {
		present[m.statusFilter] = true
	}
	var out []string
	for _, s := range canonicalStatuses {
		if present[s] {
			out = append(out, s)
			delete(present, s)
		}
	}
	var extra []string
	for s := range present {
		extra = append(extra, s)
	}
	slices.Sort(extra)
	return append(out, extra...)
}

func (m *Model) cycleStatusFilter() {
	statuses := m.availableStatuses()
	if len(statuses) == 0 {
		m.statusFilter = ""
		return
	}
	if m.statusFilter == "" {
		m.statusFilter = statuses[0]
		return
	}
	idx := slices.Index(statuses, m.statusFilter)
	if idx < 0 || idx+1 >= len(statuses) {
		m.statusFilter = ""
		return
	}
	m.statusFilter = statuses[idx+1]
}

func (m *Model) matchesKey(k model.AuditedKey, query string) bool {
	if m.statusFilter != "" && k.Status != m.statusFilter {
		return false
	}
	if !m.findingsFilter.matches(k.Findings) {
		return false
	}
	if query == "" {
		return true
	}
	for _, field := range []string{
		k.Name, k.ID, k.Hint, k.ContainerName, k.ContainerID, k.OwnerID, k.CreatedBy,
	} {
		if containsFold(field, query) {
			return true
		}
	}
	for _, tag := range k.Tags {
		if containsFold(tag, query) {
			return true
		}
	}
	return false
}

func containsFold(haystack, needle string) bool {
	return haystack != "" && strings.Contains(strings.ToLower(haystack), needle)
}

// countKeys counts matching and total keys for target idx (-1 for All) without
// allocating or sorting.
func (m *Model) countKeys(idx int) (matched, total int) {
	query := strings.ToLower(m.searchQuery())
	for i, st := range m.states {
		if (idx >= 0 && idx != i) || st.report == nil {
			continue
		}
		total += len(st.report.Keys)
		for _, k := range st.report.Keys {
			if m.matchesKey(k, query) {
				matched++
			}
		}
	}
	return matched, total
}

// visibleKeys returns the filtered and sorted keyRefs for target idx (-1 for All).
func (m *Model) visibleKeys(idx int) (matched []keyRef, total int) {
	query := strings.ToLower(m.searchQuery())
	for i, st := range m.states {
		if (idx >= 0 && idx != i) || st.report == nil {
			continue
		}
		total += len(st.report.Keys)
		for _, k := range st.report.Keys {
			if m.matchesKey(k, query) {
				matched = append(matched, keyRef{state: i, key: k})
			}
		}
	}
	sortKeys(matched, m.sortMode)
	return matched, total
}

func sortKeys(keys []keyRef, mode sortMode) {
	switch mode {
	case sortName:
		slices.SortStableFunc(keys, func(a, b keyRef) int {
			return cmp.Compare(strings.ToLower(a.key.Name), strings.ToLower(b.key.Name))
		})
	case sortLastUsed:
		slices.SortStableFunc(keys, func(a, b keyRef) int {
			return compareLastUsed(a.key, b.key)
		})
	case sortFindings:
		slices.SortStableFunc(keys, func(a, b keyRef) int {
			if c := cmp.Compare(maxSeverityRank(b.key.Findings), maxSeverityRank(a.key.Findings)); c != 0 {
				return c
			}
			return cmp.Compare(len(b.key.Findings), len(a.key.Findings))
		})
	case sortLimitUsage:
		slices.SortStableFunc(keys, func(a, b keyRef) int {
			return compareLimitUsage(a.key, b.key)
		})
	}
}

// compareLastUsed orders most recently used keys first, followed by nil
// timestamps.
func compareLastUsed(a, b model.AuditedKey) int {
	switch {
	case a.LastUsedAt != nil && b.LastUsedAt != nil:
		return b.LastUsedAt.Compare(*a.LastUsedAt)
	case a.LastUsedAt != nil:
		return -1
	case b.LastUsedAt != nil:
		return 1
	default:
		return 0
	}
}

// compareLimitUsage orders highest usage first, breaking ties by highest spend
// limit, with unset values last.
func compareLimitUsage(a, b model.AuditedKey) int {
	if c := compareDescPtr(a.UsageUSD, b.UsageUSD); c != 0 {
		return c
	}
	return compareDescPtr(a.SpendLimitUSD, b.SpendLimitUSD)
}

func compareDescPtr(a, b *float64) int {
	switch {
	case a != nil && b != nil:
		return cmp.Compare(*b, *a)
	case a != nil:
		return -1
	case b != nil:
		return 1
	default:
		return 0
	}
}
