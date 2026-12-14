package app

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/provider/openai"
)

// Principal statuses an OpenAI audit can tell apart.
const (
	principalActive = "active"
	// principalFormer is a user a key listing names who is not in the
	// organization's user list.
	principalFormer = "former"
)

// inlineOwner returns the owner a project key listing names, if it names one.
func inlineOwner(k openai.ProjectKey) (model.Principal, bool) {
	o := k.Owner
	if o == nil {
		return model.Principal{}, false
	}
	for _, p := range []*openai.Principal{o.User, o.ServiceAccount} {
		if p != nil && p.ID != "" && (p.Name != "" || p.Email != "") {
			return model.Principal{ID: p.ID, Type: o.Type, Name: p.Name, Email: p.Email}, true
		}
	}
	return model.Principal{}, false
}

// openAIPrincipals lists the organization's users, then adds the key owners
// the user list lacks: from the key listings where they name the owner, or
// from the service account lists of active projects otherwise. A list the
// credential may not read adds a gap instead of failing the audit. Archived
// projects are skipped: OpenAI refuses to list them.
func openAIPrincipals(ctx context.Context, c *openai.Client, meta provider.TargetMeta, projects []openai.Project,
	keys []model.Key, inline map[string]model.Principal) ([]model.Principal, []string, error) {
	byID := map[string]model.Principal{}
	add := func(p model.Principal) {
		p.Target, p.Provider, p.OrgID = meta.Target, meta.Provider, meta.OrgID
		byID[p.ID] = p
	}
	var gaps []string

	users, err := c.Users(ctx)
	usersLoaded := err == nil
	switch {
	case refused(err):
		gaps = append(gaps, "organization users are unavailable to this credential; owners are named only where key listings name them")
	case err != nil:
		return nil, nil, fmt.Errorf("users: %w", err)
	}
	for _, u := range users {
		add(model.Principal{ID: u.ID, Type: "user", Email: u.Email, Name: u.Name, Role: u.Role, Status: principalActive})
	}

	needAccounts := false
	for _, k := range keys {
		if _, ok := byID[k.OwnerID]; ok || k.OwnerID == "" {
			continue
		}
		if p, ok := inline[k.OwnerID]; ok {
			if p.Type == "user" && usersLoaded {
				p.Status = principalFormer
			}
			add(p)
			continue
		}
		if k.OwnerType == "service_account" {
			needAccounts = true
		}
	}
	if needAccounts {
		for _, p := range projects {
			if p.Status == projectArchived {
				continue
			}
			accounts, err := c.ServiceAccounts(ctx, p.ID)
			if refused(err) {
				gaps = append(gaps, "service accounts are unavailable to this credential; some owners are shown by ID")
				break
			}
			if err != nil {
				return nil, nil, fmt.Errorf("service accounts: %w", err)
			}
			for _, a := range accounts {
				if _, ok := byID[a.ID]; !ok {
					add(model.Principal{ID: a.ID, Type: "service_account", Name: a.Name, Role: a.Role, Status: principalActive})
				}
			}
		}
	}

	unresolved := 0
	for _, k := range keys {
		if _, ok := byID[k.OwnerID]; !ok && k.OwnerID != "" {
			unresolved++
		}
	}
	if unresolved > 0 && len(gaps) == 0 {
		gap := fmt.Sprintf("%d keys have an owner who is not a known user or service account: the owner ID is shown", unresolved)
		if unresolved == 1 {
			gap = "1 key has an owner who is not a known user or service account: the owner ID is shown"
		}
		gaps = append(gaps, gap)
	}

	out := make([]model.Principal, 0, len(byID))
	for _, p := range byID {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b model.Principal) int { return cmp.Compare(a.ID, b.ID) })
	return out, gaps, nil
}
