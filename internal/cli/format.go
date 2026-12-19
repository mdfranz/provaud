package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/sanitize"
)

const nameWidth = 32

func writeJSON(w io.Writer, r model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func writeMultiJSON(w io.Writer, r model.MultiReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func writeMultiText(w io.Writer, r model.MultiReport) error {
	var b bytes.Buffer
	succeeded, failed := 0, 0
	for i, res := range r.Targets {
		if i > 0 {
			b.WriteByte('\n')
		}
		header := fmt.Sprintf("=== %s (%s)", res.Target, res.Provider)
		if res.Report != nil && res.Report.OrgID != "" {
			header += ", org " + res.Report.OrgID
		}
		fmt.Fprintf(&b, "%s ===\n", header)
		if res.Error != "" {
			failed++
			fmt.Fprintf(&b, "ERROR (coverage gap): %s\n", res.Error)
			continue
		}
		succeeded++
		if res.Report != nil {
			if err := writeText(&b, *res.Report); err != nil {
				return err
			}
		}
	}
	if len(r.Targets) > 1 || failed > 0 {
		fmt.Fprintf(&b, "\nTargets: %d succeeded, %d failed\n", succeeded, failed)
	}
	_, err := w.Write(b.Bytes())
	return err
}

// writeText prints a table of keys, worst first, a tally of findings and the
// coverage gaps.
func writeText(w io.Writer, r model.Report) error {
	var b bytes.Buffer
	flagged := 0
	for _, k := range r.Keys {
		if len(k.Findings) > 0 {
			flagged++
		}
	}
	targetLabel := ""
	if r.Target != "" && r.Target != r.Provider {
		targetLabel = " [" + r.Target + "]"
	}
	anthropic := r.Provider == "anthropic"
	openAI := r.Provider == "openai"
	if anthropic {
		stale := ""
		if !r.Thresholds.NoStale {
			stale = fmt.Sprintf("stale >%dd, ", r.Thresholds.StaleDays)
		}
		fmt.Fprintf(&b, "Anthropic key audit%s: %d keys, %d flagged (%sold >%dd, expiring <=%dd)\n",
			targetLabel, len(r.Keys), flagged, stale, r.Thresholds.MaxAgeDays, r.Thresholds.ExpiryDays)
	} else {
		name := "OpenRouter"
		if openAI {
			name = "OpenAI"
		}
		fmt.Fprintf(&b, "%s key audit%s: %d keys, %d flagged (stale >%dd, old >%dd, expiring <=%dd)\n",
			name, targetLabel, len(r.Keys), flagged, r.Thresholds.StaleDays, r.Thresholds.MaxAgeDays, r.Thresholds.ExpiryDays)
	}
	if r.Coverage.Partial {
		fmt.Fprintf(&b, "PARTIAL COVERAGE: %s\n", r.Coverage.Reason)
	}

	if len(r.Keys) > 0 {
		b.WriteByte('\n')
		if err := writeKeyTable(&b, r, false); err != nil {
			return err
		}
		writeTally(&b, r.Keys)
	}

	if err := writeContainers(&b, r); err != nil {
		return err
	}

	if r.Changes != nil {
		if err := writeChanges(&b, *r.Changes); err != nil {
			return err
		}
	} else {
		b.WriteString("\nSnapshot changes: not checked (pass --state to save and compare snapshots)\n")
	}

	if r.Provider == "openrouter" && len(r.Principals) > 0 {
		b.WriteString("\nWorkspace members:\n")
		names := map[string]string{}
		for _, c := range r.Containers {
			names[c.ID] = c.Name
		}
		members := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		for _, p := range r.Principals {
			keys := "?"
			if p.KeyCount != nil {
				keys = strconv.Itoa(*p.KeyCount)
			}
			fmt.Fprintf(members, "  %s\t%s\t%s keys\t%s\n", sanitize.Text(cmp.Or(p.Email, p.ID), nameWidth), sanitize.Text(p.Role, sanitize.MaxLen), keys, sanitize.Text(cmp.Or(names[p.ContainerID], p.ContainerID), nameWidth))
		}
		if err := members.Flush(); err != nil {
			return err
		}
	}

	if len(r.OrgFindings) > 0 {
		b.WriteString("\nOrganization findings:\n")
		for _, p := range r.OrgFindings {
			fmt.Fprintf(&b, "  %-6s %s: %s\n", strings.ToUpper(string(p.Severity)), p.Check, p.Detail)
		}
	}

	if r.Posture != nil {
		b.WriteString("\nPosture:\n")
		for _, p := range r.Posture.Findings {
			fmt.Fprintf(&b, "  %-6s %s: %s\n", strings.ToUpper(string(p.Severity)), p.Check, p.Detail)
		}
	}

	b.WriteString("\nNot covered:\n")
	for _, g := range r.Coverage.Gaps {
		fmt.Fprintf(&b, "  - %s\n", g)
	}
	_, err := w.Write(b.Bytes())
	return err
}

// writeKeyTable prints one row per key. An inventory table shows the key ID in
// place of the risk and findings columns.
func writeKeyTable(b *bytes.Buffer, r model.Report, inventory bool) error {
	workspaces := map[string]bool{}
	for _, k := range r.Keys {
		workspaces[k.ContainerID] = true
	}
	anthropic := r.Provider == "anthropic"
	openAI := r.Provider == "openai"
	openRouter := r.Provider == "openrouter"
	showWorkspace := len(workspaces) > 1
	t := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	header := []string{"RISK", "NAME", "STATUS", "AGE", "LAST USED", "EXPIRES", "LIMIT", "USAGE", "FINDINGS"}
	// columns picks the cells of keyRow that the provider can fill.
	columns := []int{0, 1, 2, 3, 4, 5, 6, 7, 8}
	lookback := 0
	if anthropic {
		columns = []int{0, 1, 2, 3, 5, 8}
		if r.Usage != nil {
			lookback = int(r.GeneratedAt.Sub(r.Usage.Start) / (24 * time.Hour))
			columns = []int{0, 1, 2, 3, 4, 5, 8}
			if r.Usage.CostAvailable {
				header[7] = fmt.Sprintf("COST %dd", lookback)
				columns = []int{0, 1, 2, 3, 4, 5, 7, 8}
			}
		}
		header = pick(header, columns)
	}
	container := "WORKSPACE"
	if openAI {
		// Spend limits and usage are not collected.
		columns = []int{0, 1, 2, 3, 4, 5, 8}
		header = pick(header, columns)
		container = "PROJECT"
	}
	if anthropic || openAI || openRouter {
		header = slices.Insert(header, 2, "OWNER")
	}
	if showWorkspace {
		header = slices.Insert(header, 2, container)
	}
	if openAI {
		header = slices.Insert(header, 2, "CLASS")
	}
	if inventory {
		// Every column set starts with RISK and ends with FINDINGS.
		header = slices.Insert(header[1:len(header)-1], 0, "ID")
	}
	fmt.Fprintln(t, strings.Join(header, "\t"))
	principals := map[string]model.Principal{}
	for _, p := range r.Principals {
		principals[p.ID] = p
	}
	for _, k := range r.Keys {
		row := keyRow(k, r.GeneratedAt)
		workspace := k.ContainerName
		if anthropic {
			// No match means no use as far as the data reaches, or
			// unknown if it is incomplete.
			if r.Usage != nil && k.LastUsedAt == nil {
				row[4] = "unknown"
				if r.Usage.Complete {
					row[4] = "none to " + r.Usage.CoveredThrough.UTC().Format(time.DateOnly)
				}
			}
			row = pick(row, columns)
			if workspace == "" {
				workspace = k.ContainerID
			}
			if workspace == "" {
				workspace = "(organization)"
			}
		}
		if openAI {
			row = pick(row, columns)
			if k.ContainerID == "" {
				workspace = "(organization)"
				if k.Class != "admin" {
					workspace = "(unknown)"
				}
			}
		}
		if anthropic || openAI || openRouter {
			row = slices.Insert(row, 2, sanitize.Text(ownerLabel(k.Key, principals), nameWidth))
		}
		if showWorkspace {
			row = slices.Insert(row, 2, sanitize.Text(workspace, nameWidth))
		}
		if openAI {
			row = slices.Insert(row, 2, k.Class)
		}
		if inventory {
			row = slices.Insert(row[1:len(row)-1], 0, sanitize.Text(k.ID, sanitize.MaxLen))
		}
		fmt.Fprintln(t, strings.Join(row, "\t"))
	}
	return t.Flush()
}

func pick(cells []string, columns []int) []string {
	out := make([]string, len(columns))
	for i, c := range columns {
		out[i] = cells[c]
	}
	return out
}

func writeChanges(b *bytes.Buffer, diff model.SnapshotDiff) error {
	b.WriteString("\nSnapshot changes\n")
	switch diff.Status {
	case model.SnapshotNoBaseline:
		b.WriteString("No previous snapshot. Saved this run as the baseline.\n")
	case model.SnapshotSkipped:
		fmt.Fprintf(b, "Comparison skipped because %s. Saved this run as the baseline.\n", diff.Reason)
	case model.SnapshotCompared:
		fmt.Fprintf(b, "%d new, %d vanished, %d changed\n", len(diff.New), len(diff.Vanished), len(diff.Changed))
		if len(diff.New)+len(diff.Vanished)+len(diff.Changed) > 0 {
			t := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
			fmt.Fprintln(t, "CHANGE\tKEY\tWORKSPACE\tFIELDS")
			writeRow := func(change string, key model.SnapshotKey, fields string) {
				fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", change,
					sanitize.Text(key.Name, nameWidth), sanitize.Text(key.ContainerID, sanitize.MaxLen), fields)
			}
			for _, key := range diff.New {
				writeRow("new", key, "-")
			}
			for _, key := range diff.Vanished {
				writeRow("vanished", key, "-")
			}
			for _, change := range diff.Changed {
				writeRow("changed", change.After, strings.Join(change.Fields, ", "))
			}
			if err := t.Flush(); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(b, diff.Note)
	return nil
}

func keyRow(k model.AuditedKey, now time.Time) []string {
	risk, checks := "ok", "-"
	if len(k.Findings) > 0 {
		risk = strings.ToUpper(string(k.Findings[0].Severity))
		names := make([]string, len(k.Findings))
		for i, f := range k.Findings {
			names[i] = f.Check
		}
		checks = strings.Join(names, ", ")
	} else if k.Status == model.StatusUnknown {
		risk = "unknown"
	}

	lastUsed := "never"
	switch {
	case k.LastUsedAt != nil:
		lastUsed = ago(now.Sub(*k.LastUsedAt))
	case k.LastUsedSource == model.LastUsedUnavailable:
		lastUsed = "unknown"
		if k.Provider == "openrouter" {
			lastUsed = "none since 2026"
		}
	}
	expires := "never"
	if k.ExpiresAt != nil {
		expires = k.ExpiresAt.UTC().Format(time.DateOnly)
	}
	var usage float64
	for _, u := range []*float64{k.UsageUSD, k.BYOKUsageUSD} {
		if u != nil {
			usage += *u
		}
	}
	limit := "none"
	if k.SpendLimitUSD != nil {
		limit = fmt.Sprintf("$%.2f", *k.SpendLimitUSD)
		if k.LimitReset != "" {
			limit += " " + k.LimitReset
		}
	}
	return []string{
		risk, sanitize.Text(k.Name, nameWidth), k.Status, fmt.Sprintf("%dd", int(now.Sub(k.CreatedAt).Hours()/24)),
		lastUsed, expires, limit, fmt.Sprintf("$%.2f", usage), checks,
	}
}

// ownerLabel names a key's owner as specifically as the report's principals
// allow, falling back to the owner ID.
func ownerLabel(k model.Key, principals map[string]model.Principal) string {
	id := k.OwnerID
	if id == "" && k.Provider == "openrouter" {
		// OpenRouter keys have a creator and no separate owner. Elsewhere a
		// creator is not an owner, so a key without one shows "-".
		id = k.CreatedBy
	}
	p := principals[id]
	for _, s := range []string{p.Email, p.Name, id} {
		if s != "" {
			return s
		}
	}
	return "-"
}

func ago(d time.Duration) string {
	switch days := int(d.Hours() / 24); {
	case days < 1:
		return "today"
	default:
		return fmt.Sprintf("%dd ago", days)
	}
}

// writeTally explains each finding that occurred, worst first.
func writeTally(b *bytes.Buffer, keys []model.AuditedKey) {
	meaning := map[string]string{
		"stale": "not used recently", "no-expiry": "never expires", "no-limit": "can spend without a cap",
		"old": "due for rotation", "byok-uncapped": "BYOK usage is outside the limit",
		"expiring": "expires soon; rotate if still used",
		"disabled": "disabled; delete if unneeded", "expired": "expired; delete",
		"inactive":          "inactive; archive if unneeded",
		"duplicate-name":    "name is not unique",
		"orphaned":          "creator or owner is no longer an org user",
		"default-workspace": "active key is scoped to the default workspace",
		"excess-admin":      "more Admin keys than needed",
	}
	count := map[string]int{}
	var order []string
	for _, k := range keys {
		for _, f := range k.Findings {
			if count[f.Check] == 0 {
				order = append(order, f.Check)
			}
			count[f.Check]++
		}
	}
	if len(order) == 0 {
		return
	}
	b.WriteString("\nFindings:\n")
	for _, c := range order {
		fmt.Fprintf(b, "  %-15s %3d  %s\n", c, count[c], meaning[c])
	}
}

// writeContainers lists every workspace or project with its key count,
// including ones with no keys. Archived OpenAI projects cannot be listed, so
// their count is unknown.
func writeContainers(b *bytes.Buffer, r model.Report) error {
	if len(r.Containers) == 0 {
		return nil
	}
	label := "Workspaces"
	if r.Provider == "openai" {
		label = "Projects"
	}
	keys := map[string]int{}
	for _, k := range r.Keys {
		keys[k.ContainerID]++
	}
	containers := slices.Clone(r.Containers)
	slices.SortStableFunc(containers, func(a, b model.Container) int {
		if isArchived(a) != isArchived(b) {
			if !isArchived(a) {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	fmt.Fprintf(b, "\n%s (%d):\n", label, len(containers))
	t := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "  NAME\tSTATUS\tKEYS")
	for _, c := range containers {
		status, count := "active", strconv.Itoa(keys[c.ID])
		if isArchived(c) {
			status = "archived"
			if r.Provider == "openai" {
				count = "not listed"
			}
		}
		if c.IsDefault {
			status += ", default"
		}
		fmt.Fprintf(t, "  %s\t%s\t%s\n", sanitize.Text(c.Name, nameWidth), status, count)
	}
	return t.Flush()
}

func isArchived(c model.Container) bool { return c.Archived || c.ArchivedAt != nil }
