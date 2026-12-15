package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/sanitize"
)

// writeCases prints which targets own a safety case. It returns an error when
// no target owns it: a failed target may be the owner, so that error says so.
func writeCases(w io.Writer, opts options, lookups []model.CaseLookup) error {
	var b bytes.Buffer
	if opts.json {
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		if err := enc.Encode(lookups); err != nil {
			return err
		}
	} else if err := writeCasesText(&b, opts.query, lookups); err != nil {
		return err
	}
	if _, err := w.Write(b.Bytes()); err != nil {
		return err
	}
	if slices.ContainsFunc(lookups, func(l model.CaseLookup) bool { return l.Result == model.CaseOwned }) {
		return nil
	}
	failed := 0
	for _, l := range lookups {
		if l.Result == model.CaseError {
			failed++
		}
	}
	id := sanitize.Text(opts.query, sanitize.MaxLen)
	if failed > 0 {
		return fmt.Errorf("no target owns safety case %q, but %d of %d lookups failed", id, failed, len(lookups))
	}
	return errors.New("no target owns safety case \"" + id + "\": it belongs to another organization or does not exist")
}

func writeCasesText(b *bytes.Buffer, id string, lookups []model.CaseLookup) error {
	fmt.Fprintf(b, "Safety case %s\n\n", sanitize.Text(id, sanitize.MaxLen))
	t := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "TARGET\tRESULT")
	for _, l := range lookups {
		result := "owns this case"
		switch l.Result {
		case model.CaseNotFound:
			result = "not found (another organization, or no such case)"
		case model.CaseError:
			result = "ERROR: " + l.Error
		}
		fmt.Fprintf(t, "%s\t%s\n", sanitize.Text(l.Target, sanitize.MaxLen), sanitize.Text(result, 4*sanitize.MaxLen))
	}
	if err := t.Flush(); err != nil {
		return err
	}
	for _, l := range lookups {
		if l.Case == nil {
			continue
		}
		b.WriteByte('\n')
		if err := writeFields(b, struct {
			Target string `json:"target"`
			*model.SafetyCase
		}{l.Target, l.Case}); err != nil {
			return err
		}
	}
	if !strings.HasSuffix(b.String(), "\n") {
		b.WriteByte('\n')
	}
	return nil
}
