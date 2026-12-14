package app

import (
	"context"
	"fmt"
	"slices"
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
			if len(members) > 0 {
				gap("OpenRouter members have no name or email in the API; they appear as user IDs")
			}
		}

		b, err := c.WorkspaceBudgets(ctx, id)
		switch {
		case refused(err):
			gap("workspace budgets are unavailable to this credential")
		case err != nil:
			return out, fmt.Errorf("workspace budgets: %w", err)
		case b.Count == 0:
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

// openRouterChecker adds the creator check to the key checks. Keys in a
// workspace whose members could not be read are not judged.
func openRouterChecker(members map[string]map[string]bool) checker {
	return func(k model.Key, th model.Thresholds, now time.Time) []model.Finding {
		f := check(k, th, now)
		in, known := members[k.ContainerID]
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
			Detail:   "key creator is not a member of the key's workspace; the key stays active after the member left",
		})
	}
}
