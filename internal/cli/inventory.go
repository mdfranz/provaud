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

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/sanitize"
)

// object is a kind of thing list and get show.
type object string

const (
	objectKeys       object = "keys"
	objectWorkspaces object = "workspaces"
	objectUsers      object = "users"
	// objectCases are OpenAI safety enforcement cases: get only, by ID.
	objectCases object = "cases"
)

func parseObject(s string) (object, bool) {
	switch s {
	case "key", "keys":
		return objectKeys, true
	case "workspace", "workspaces", "project", "projects", "container", "containers":
		return objectWorkspaces, true
	case "user", "users", "principal", "principals":
		return objectUsers, true
	case "case", "cases", "safety-case", "safety-cases":
		return objectCases, true
	}
	return "", false
}

// item is one listed object and what get can match it by.
type item struct {
	id    string
	names []string
	value any
}

// items projects the report onto one kind of object, ordered by name.
func items(r model.Report, obj object) []item {
	var out []item
	switch obj {
	case objectKeys:
		for _, k := range r.Keys {
			out = append(out, item{k.ID, []string{k.Name}, k.Key})
		}
	case objectWorkspaces:
		for _, c := range r.Containers {
			out = append(out, item{c.ID, []string{c.Name}, c})
		}
	case objectUsers:
		for _, p := range r.Principals {
			out = append(out, item{p.ID, []string{p.Name, p.Email}, p})
		}
	}
	slices.SortStableFunc(out, func(a, b item) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.names[0]), strings.ToLower(b.names[0])), strings.Compare(a.id, b.id))
	})
	return out
}

type inventoryResult struct {
	Target   string          `json:"target"`
	Provider string          `json:"provider"`
	Object   object          `json:"object"`
	Items    []any           `json:"items"`
	Coverage *model.Coverage `json:"coverage,omitempty"`
	Error    string          `json:"error,omitempty"`

	report  *model.Report
	matches []item
}

// writeInventory prints the result of list or get. For get it returns an error
// when a name is ambiguous, or when nothing matches and every target was
// collected; the caller reports failed targets.
func writeInventory(w io.Writer, opts options, targets []model.TargetResult) error {
	results := make([]inventoryResult, len(targets))
	for i, t := range targets {
		results[i] = inventoryResult{Target: t.Target, Provider: t.Provider, Object: opts.object, Error: t.Error, report: t.Report}
		if t.Report != nil {
			results[i].Coverage = &t.Report.Coverage
			results[i].matches = items(*t.Report, opts.object)
		}
	}
	found := 0
	if opts.command == cmdGet {
		var err error
		if found, err = match(results, opts.query); err != nil {
			return err
		}
	}
	for i := range results {
		results[i].Items = []any{}
		for _, it := range results[i].matches {
			results[i].Items = append(results[i].Items, it.value)
		}
	}

	var b bytes.Buffer
	if opts.json {
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			return err
		}
	} else if err := writeInventoryText(&b, opts, results, found); err != nil {
		return err
	}
	if _, err := w.Write(b.Bytes()); err != nil {
		return err
	}
	// A failed target may hold the item, so "not found" would be a guess.
	failed := slices.ContainsFunc(results, func(r inventoryResult) bool { return r.Error != "" })
	if opts.command == cmdGet && found == 0 && !failed {
		return fmt.Errorf("no %s with ID or name %q was found", strings.TrimSuffix(string(opts.object), "s"), opts.query)
	}
	return nil
}

// match narrows each result to the items the query names and returns how many
// there are. IDs take precedence over names. Rows sharing an ID, such as one
// user's workspace memberships, are one object; a name shared by different IDs
// is an error.
func match(results []inventoryResult, query string) (int, error) {
	byID := func(it item) bool { return it.id == query }
	byName := func(it item) bool {
		return slices.ContainsFunc(it.names, func(n string) bool { return n == query })
	}
	matched := byName
	for _, r := range results {
		if slices.ContainsFunc(r.matches, byID) {
			matched = byID
			break
		}
	}
	found := 0
	var ids, labels []string
	for i := range results {
		results[i].matches = slices.DeleteFunc(results[i].matches, func(it item) bool { return !matched(it) })
		for _, it := range results[i].matches {
			found++
			if !slices.Contains(ids, it.id) {
				ids = append(ids, it.id)
				labels = append(labels, results[i].Target+": "+sanitize.Text(it.id, sanitize.MaxLen))
			}
		}
	}
	if len(ids) > 1 {
		return 0, fmt.Errorf("%q matches more than one ID; use one of: %s", query, strings.Join(labels, ", "))
	}
	return found, nil
}

func writeInventoryText(b *bytes.Buffer, opts options, results []inventoryResult, found int) error {
	printed := 0
	for _, res := range results {
		// Once get has a match, targets without one are noise.
		if found > 0 && len(res.matches) == 0 && res.Error == "" {
			continue
		}
		if printed > 0 {
			b.WriteByte('\n')
		}
		printed++
		if len(results) > 1 {
			fmt.Fprintf(b, "=== %s (%s) ===\n", res.Target, res.Provider)
		}
		if res.Error != "" {
			fmt.Fprintf(b, "ERROR (coverage gap): %s\n", res.Error)
			continue
		}
		if res.Coverage.Partial {
			fmt.Fprintf(b, "PARTIAL COVERAGE: %s\n", res.Coverage.Reason)
		}
		if opts.command == cmdGet {
			for i, it := range res.matches {
				if i > 0 {
					b.WriteByte('\n')
				}
				if err := writeFields(b, it.value); err != nil {
					return err
				}
			}
		} else if err := writeList(b, *res.report, opts.object, res.matches); err != nil {
			return err
		}
		if len(res.Coverage.Gaps) > 0 {
			// No blank line when get matched nothing to separate from.
			if opts.command != cmdGet || len(res.matches) > 0 {
				b.WriteByte('\n')
			}
			b.WriteString("Not covered:\n")
			for _, g := range res.Coverage.Gaps {
				fmt.Fprintf(b, "  - %s\n", g)
			}
		}
	}
	return nil
}

func writeList(b *bytes.Buffer, r model.Report, obj object, list []item) error {
	noun := string(obj)
	if obj == objectWorkspaces && r.Provider == "openai" {
		noun = "projects"
	}
	fmt.Fprintf(b, "%d %s\n", len(list), noun)
	if len(list) == 0 {
		return nil
	}
	b.WriteByte('\n')
	if obj == objectKeys {
		keys := make([]model.AuditedKey, len(list))
		for i, it := range list {
			keys[i] = model.AuditedKey{Key: it.value.(model.Key)}
		}
		r.Keys = keys
		return writeKeyTable(b, r, true)
	}

	t := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	row := func(cells ...string) {
		for i, c := range cells {
			cells[i] = cmp.Or(sanitize.Text(c, sanitize.MaxLen), "-")
		}
		fmt.Fprintln(t, strings.Join(cells, "\t"))
	}
	if obj == objectWorkspaces {
		keys := map[string]int{}
		for _, k := range r.Keys {
			keys[k.ContainerID]++
		}
		row("ID", "NAME", "STATUS", "KEYS")
		for _, it := range list {
			c := it.value.(model.Container)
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
			row(c.ID, c.Name, status, count)
		}
		return t.Flush()
	}

	workspaces := map[string]string{}
	for _, c := range r.Containers {
		workspaces[c.ID] = c.Name
	}
	// Only providers with per-workspace memberships can fill WORKSPACE.
	showWorkspace := slices.ContainsFunc(list, func(it item) bool { return it.value.(model.Principal).ContainerID != "" })
	header := []string{"ID", "EMAIL", "NAME", "TYPE", "ROLE", "STATUS"}
	if showWorkspace {
		header = append(header, "WORKSPACE")
	}
	row(header...)
	for _, it := range list {
		p := it.value.(model.Principal)
		cells := []string{p.ID, p.Email, p.Name, p.Type, p.Role, p.Status}
		if showWorkspace {
			cells = append(cells, cmp.Or(workspaces[p.ContainerID], p.ContainerID))
		}
		row(cells...)
	}
	return t.Flush()
}

// writeFields prints every field of v's JSON form, in struct order, one per
// line.
func writeFields(b *bytes.Buffer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if _, err := dec.Token(); err != nil { // the opening brace
		return err
	}
	t := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return err
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
		value := string(raw)
		var s string
		if json.Unmarshal(raw, &s) == nil && value != "null" {
			value = s
		}
		if value == "null" || value == "" {
			value = "-"
		}
		fmt.Fprintf(t, "%s:\t%s\n", name, sanitize.Text(value, 4*sanitize.MaxLen))
	}
	return t.Flush()
}
