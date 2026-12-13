package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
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

// writeText prints a table of keys, worst first, a tally of findings and the
// coverage gaps.
func writeText(w io.Writer, r model.Report) error {
	var b bytes.Buffer
	flagged := 0
	workspaces := map[string]bool{}
	for _, k := range r.Keys {
		if len(k.Findings) > 0 {
			flagged++
		}
		workspaces[k.ContainerID] = true
	}
	fmt.Fprintf(&b, "OpenRouter key audit: %d keys, %d flagged (stale >%dd, old >%dd, expiring <=%dd)\n",
		len(r.Keys), flagged, r.Thresholds.StaleDays, r.Thresholds.MaxAgeDays, r.Thresholds.ExpiryDays)
	if r.Coverage.Partial {
		fmt.Fprintf(&b, "PARTIAL COVERAGE: %s\n", r.Coverage.Reason)
	}

	if len(r.Keys) > 0 {
		showWorkspace := len(workspaces) > 1
		b.WriteByte('\n')
		t := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		header := []string{"RISK", "NAME", "STATUS", "AGE", "LAST USED", "EXPIRES", "LIMIT", "USAGE", "FINDINGS"}
		if showWorkspace {
			header = slices.Insert(header, 2, "WORKSPACE")
		}
		fmt.Fprintln(t, strings.Join(header, "\t"))
		for _, k := range r.Keys {
			row := keyRow(k, r.GeneratedAt)
			if showWorkspace {
				row = slices.Insert(row, 2, sanitize.Text(k.ContainerName, nameWidth))
			}
			fmt.Fprintln(t, strings.Join(row, "\t"))
		}
		if err := t.Flush(); err != nil {
			return err
		}
		writeTally(&b, r.Keys)
	}

	if r.Changes != nil {
		if err := writeChanges(&b, *r.Changes); err != nil {
			return err
		}
	}

	b.WriteString("\nNot covered:\n")
	for _, g := range r.Coverage.Gaps {
		fmt.Fprintf(&b, "  - %s\n", g)
	}
	_, err := w.Write(b.Bytes())
	return err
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
	}

	lastUsed := "never"
	switch {
	case k.LastUsedAt != nil:
		lastUsed = ago(now.Sub(*k.LastUsedAt))
	case k.LastUsedSource == model.LastUsedUnavailable:
		lastUsed = "none since 2026"
	}
	expires := "never"
	if k.ExpiresAt != nil {
		expires = k.ExpiresAt.UTC().Format(time.DateOnly)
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
		lastUsed, expires, limit, fmt.Sprintf("$%.2f", k.UsageUSD+k.BYOKUsageUSD), checks,
	}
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
		"duplicate-name": "name is not unique",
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
