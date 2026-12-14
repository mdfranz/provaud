package app

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
)

const (
	maxAdminUsers  = 3
	staleInviteAge = 7 * day
)

type anthropicOrgData struct {
	containers    []model.Container
	principals    []model.Principal
	invites       []model.Invite
	spendControls []model.SpendControl
	gaps          []string
	ctx           anthropicOrgContext
}

type anthropicOrgContext struct {
	usersLoaded       bool
	activeUsers       map[string]bool
	defaultWorkspaces map[string]bool
	workspaceNames    map[string]string
}

func collectAnthropicOrg(ctx context.Context, c *anthropic.Client, meta provider.TargetMeta) (anthropicOrgData, error) {
	out := anthropicOrgData{
		ctx: anthropicOrgContext{
			activeUsers:       map[string]bool{},
			defaultWorkspaces: map[string]bool{},
			workspaceNames:    map[string]string{},
		},
	}

	var cl provider.ContainerLister = c
	containers, err := cl.ListContainers(ctx, meta)
	switch {
	case refused(err):
		out.gaps = append(out.gaps, "workspaces are unavailable to this credential; default workspace checks skipped")
	case err != nil:
		return out, err
	default:
		out.containers = containers
		for _, ws := range containers {
			out.ctx.workspaceNames[ws.ID] = ws.Name
			if ws.IsDefault {
				out.ctx.defaultWorkspaces[ws.ID] = true
			}
		}
	}

	var pl provider.PrincipalLister = c
	principals, err := pl.ListPrincipals(ctx, meta)
	switch {
	case refused(err):
		out.gaps = append(out.gaps, "organization users are unavailable to this credential; orphan-key and admin-count checks skipped")
	case err != nil:
		return out, err
	default:
		out.principals = principals
		out.ctx.usersLoaded = true
		for _, p := range principals {
			out.ctx.activeUsers[p.ID] = true
		}
	}

	invites, err := pl.ListInvites(ctx, meta)
	switch {
	case refused(err):
		out.gaps = append(out.gaps, "organization invites are unavailable to this credential; stale-invite checks skipped")
	case err != nil:
		return out, err
	default:
		out.invites = invites
	}

	var wsIDs []string
	for _, ws := range out.containers {
		if ws.ArchivedAt == nil {
			wsIDs = append(wsIDs, ws.ID)
		}
	}
	var sl provider.SpendControlLister = c
	controls, err := sl.ListSpendControls(ctx, meta, wsIDs)
	switch {
	case refused(err):
		out.gaps = append(out.gaps, "rate limits are unavailable to this credential")
	case err != nil:
		return out, err
	default:
		out.spendControls = controls
	}
	return out, nil
}

func checkAnthropicKeyOrg(k model.Key, org anthropicOrgContext) []model.Finding {
	switch k.Status {
	case model.StatusArchived, model.StatusInactive, model.StatusExpired:
		return nil
	}
	var f []model.Finding
	if k.ContainerID != "" && org.defaultWorkspaces[k.ContainerID] {
		f = append(f, model.Finding{
			Check:    CheckDefaultWorkspace,
			Severity: model.Medium,
			Detail:   "active key is scoped to the default workspace; move to a dedicated workspace",
		})
	}
	if !org.usersLoaded {
		return f
	}
	switch k.OwnerType {
	case "user":
		if k.OwnerID != "" && !org.activeUsers[k.OwnerID] {
			f = append(f, model.Finding{
				Check:    CheckOrphaned,
				Severity: model.Medium,
				Detail:   "personal key owner is no longer an organization user; personal keys stop working on removal (deactivate or archive)",
			})
		}
	case "service_account":
		if isDepartedUserCreator(k, org.activeUsers) {
			f = append(f, model.Finding{
				Check:    CheckOrphaned,
				Severity: model.High,
				Detail:   "service-account key creator is no longer an organization user; key remains active after offboarding",
			})
		}
	default:
		if isDepartedUserCreator(k, org.activeUsers) {
			f = append(f, model.Finding{
				Check:    CheckOrphaned,
				Severity: model.High,
				Detail:   "workspace key creator is no longer an organization user; key remains active after offboarding",
			})
		}
	}
	return f
}

func isDepartedUserCreator(k model.Key, activeUsers map[string]bool) bool {
	if k.CreatedBy == "" {
		return false
	}
	if k.CreatedByType != "" && k.CreatedByType != "user" {
		return false
	}
	return !activeUsers[k.CreatedBy]
}

func checkAnthropicOrg(principals []model.Principal, invites []model.Invite, now time.Time) []model.Finding {
	var f []model.Finding
	admins := 0
	for _, p := range principals {
		if p.Role == "admin" {
			admins++
		}
	}
	if admins > maxAdminUsers {
		f = append(f, model.Finding{
			Check:    CheckExcessAdmins,
			Severity: model.Medium,
			Detail:   fmt.Sprintf("%d organization users have the admin role (recommended <= %d)", admins, maxAdminUsers),
		})
	}
	for _, inv := range invites {
		if inv.Status != "pending" {
			continue
		}
		sev := model.Low
		if inv.Role == "admin" {
			sev = model.Medium
		}
		switch {
		case inv.ExpiresAt != nil && !inv.ExpiresAt.After(now):
			f = append(f, model.Finding{
				Check:    CheckStaleInvite,
				Severity: sev,
				Detail:   fmt.Sprintf("invite %s (%s) is still pending past expiry; Anthropic invites expire after 21 days", inv.ID, inv.Role),
			})
		case inv.CreatedAt != nil && now.Sub(*inv.CreatedAt) > staleInviteAge:
			days := int(now.Sub(*inv.CreatedAt) / day)
			f = append(f, model.Finding{
				Check:    CheckStaleInvite,
				Severity: sev,
				Detail:   fmt.Sprintf("invite %s (%s) has been pending for %d days; Anthropic invites expire after 21 days", inv.ID, inv.Role, days),
			})
		}
	}
	slices.SortStableFunc(f, func(a, b model.Finding) int { return b.Severity.Rank() - a.Severity.Rank() })
	return f
}
