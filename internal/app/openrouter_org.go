package app

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mdfranz/provaud/internal/config"
	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/openrouter"
)

// CheckNoBudget flags a workspace with no budget.
const CheckNoBudget = "no-budget"

// defaultWorkspace names the credential's own workspace when no workspace was
// found from its keys.
const defaultWorkspace = "default"

type openRouterOrgData struct {
	containers []model.Container
	principals []model.Principal
	findings   []model.Finding
	gaps       []string
	// members maps a workspace ID to its member user IDs, for workspaces whose
	// members were read.
	members map[string]map[string]bool
	// orgMembers holds the organization's user IDs; nil when not readable.
	orgMembers map[string]bool
	// workspaceIDs are the workspaces the settings were read for.
	workspaceIDs []string
}

// collectOpenRouterOrg reads members, settings and budgets for each
// workspace. A workspace-scoped management key can read these for its own
// workspace; anything refused becomes a gap, never an error.
func collectOpenRouterOrg(ctx context.Context, c *openrouter.Client, t config.Target, workspaceIDs []string, keys []model.Key) (openRouterOrgData, error) {
	out := openRouterOrgData{members: map[string]map[string]bool{}}
	ids := workspaceIDs
	if len(ids) == 0 {
		ids = []string{defaultWorkspace}
	}
	gapSeen := map[string]bool{}
	gap := func(s string) {
		if !gapSeen[s] {
			gapSeen[s] = true
			out.gaps = append(out.gaps, s)
		}
	}
	seen := map[string]bool{}
	// Names and emails come only from the organization list.
	people := map[string]openrouter.OrgMember{}
	org, err := c.OrgMembers(ctx)
	switch {
	case refused(err):
		gap("member names and emails need an organization-scoped management key; members appear as user IDs")
	case err != nil:
		return out, fmt.Errorf("organization members: %w", err)
	default:
		out.orgMembers = map[string]bool{}
		for _, m := range org {
			out.orgMembers[m.ID] = true
			people[m.ID] = m
		}
	}
	for _, id := range ids {
		d, err := c.Workspace(ctx, id)
		switch {
		case refused(err):
			gap("workspace settings are unavailable to this credential")
		case err != nil:
			return out, fmt.Errorf("workspace settings: %w", err)
		default:
			if seen[d.ID] {
				continue
			}
			seen[d.ID] = true
			out.workspaceIDs = append(out.workspaceIDs, d.ID)
			out.containers = append(out.containers, model.Container{
				Target: t.Name, Provider: t.Provider, ID: d.ID, Name: d.Name, CreatedAt: d.CreatedAt,
				Settings: map[string]bool{
					"include_byok_in_budgets": d.IncludeBYOKInBudgets,
					"io_logging_enabled":      d.IOLoggingEnabled,
					"observability_broadcast": d.ObservabilityBroadcast,
					"data_discount_logging":   d.DataDiscountLoggingEnabled,
					"has_default_guardrail":   d.DefaultGuardrailID != nil && *d.DefaultGuardrailID != "",
				},
			})
			id = d.ID
		}

		members, err := c.WorkspaceMembers(ctx, id)
		// The "default" alias stands in until a response names the workspace.
		if id == defaultWorkspace && len(members) > 0 && members[0].WorkspaceID != "" {
			id = members[0].WorkspaceID
		}
		// With one workspace in view, a key listed without a workspace ID is
		// in it.
		if len(ids) == 1 && id != defaultWorkspace {
			for i := range keys {
				if keys[i].ContainerID == "" {
					keys[i].ContainerID = id
				}
			}
		}
		switch {
		case refused(err):
			gap("workspace members are unavailable to this credential")
		case err != nil:
			return out, fmt.Errorf("workspace members: %w", err)
		default:
			out.members[id] = map[string]bool{}
			for _, m := range members {
				out.members[id][m.UserID] = true
				p := model.Principal{
					Target: t.Name, Provider: t.Provider, ID: m.UserID, Type: "user", Role: m.Role,
					AddedAt: m.CreatedAt, ContainerID: id,
				}
				person := people[m.UserID]
				p.Email, p.Name = person.Email, fullName(person)
				n := 0
				for _, k := range keys {
					if k.CreatedBy == m.UserID && k.ContainerID == id {
						n++
					}
				}
				p.KeyCount = &n
				out.principals = append(out.principals, p)
			}
			out.findings = append(out.findings, checkOpenRouterAdmins(members, id)...)
		}

		budgets, err := c.WorkspaceBudgets(ctx, id)
		switch {
		case refused(err):
			gap("workspace budgets are unavailable to this credential")
		case err != nil:
			return out, fmt.Errorf("workspace budgets: %w", err)
		case budgets == 0:
			out.findings = append(out.findings, model.Finding{
				Check:    CheckNoBudget,
				Severity: model.Low,
				Detail:   fmt.Sprintf("workspace %s has no budget; spend is capped only by per-key limits", id),
			})
		}
	}
	slices.SortStableFunc(out.findings, func(a, b model.Finding) int { return b.Severity.Rank() - a.Severity.Rank() })
	return out, nil
}

// checkOpenRouterAdmins flags a workspace with more admins than recommended.
func checkOpenRouterAdmins(members []openrouter.Member, workspaceID string) []model.Finding {
	admins := 0
	for _, m := range members {
		if m.Role == "admin" {
			admins++
		}
	}
	if admins <= maxAdminUsers {
		return nil
	}
	return []model.Finding{{
		Check:    CheckExcessAdmins,
		Severity: model.Medium,
		Detail:   fmt.Sprintf("%d members of workspace %s have the admin role (recommended <= %d)", admins, workspaceID, maxAdminUsers),
	}}
}

func fullName(m openrouter.OrgMember) string {
	var parts []string
	for _, p := range []*string{m.FirstName, m.LastName} {
		if p != nil && *p != "" {
			parts = append(parts, *p)
		}
	}
	return strings.Join(parts, " ")
}

// openRouterChecker adds the creator check to the key checks. A creator is
// judged against the organization's members when they could be read, since a
// non-default workspace lists only explicit members. Otherwise it is judged
// against the key's workspace, and not at all if that could not be read.
func openRouterChecker(d openRouterOrgData) checker {
	return func(k model.Key, th model.Thresholds, now time.Time) []model.Finding {
		f := check(k, th, now)
		in, known, where := d.orgMembers, d.orgMembers != nil, "organization"
		if !known {
			in, known = d.members[k.ContainerID]
			where = "key's workspace"
		}
		if !known || k.CreatedBy == "" || in[k.CreatedBy] {
			return f
		}
		switch k.Status {
		case model.StatusExpired, model.StatusDisabled:
			return f
		}
		return append(f, model.Finding{
			Check:    CheckOrphaned,
			Severity: model.Medium,
			Detail:   "key creator is not a member of the " + where + "; the key stays active after the member left",
		})
	}
}
