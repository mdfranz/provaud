package app

import (
	"context"
	"fmt"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/openai"
)

// owner is what a key's owner ID resolves to.
type owner struct{ name, email string }

// openAIOwners maps user and service account IDs to names. A list the
// credential may not read leaves its owners unresolved and adds a gap.
// Archived projects are skipped: OpenAI refuses to list them.
func openAIOwners(ctx context.Context, c *openai.Client, projects []openai.Project) (map[string]owner, []string, error) {
	owners := map[string]owner{}
	var gaps []string
	users, err := c.Users(ctx)
	switch {
	case refused(err):
		gaps = append(gaps, "user names are unavailable: the audit key cannot list users")
	case err != nil:
		return nil, nil, fmt.Errorf("users: %w", err)
	}
	for _, u := range users {
		owners[u.ID] = owner{name: u.Name, email: u.Email}
	}
	for _, p := range projects {
		if p.Status == projectArchived {
			continue
		}
		accounts, err := c.ServiceAccounts(ctx, p.ID)
		if refused(err) {
			gaps = append(gaps, "service account names are unavailable: the audit key cannot list them")
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("service accounts: %w", err)
		}
		for _, a := range accounts {
			owners[a.ID] = owner{name: a.Name}
		}
	}
	return owners, gaps, nil
}

// nameOwners fills in owner names and returns how many owners were not found.
func nameOwners(keys []model.Key, owners map[string]owner) int {
	unresolved := 0
	for i := range keys {
		k := &keys[i]
		if k.OwnerID == "" {
			continue
		}
		o, ok := owners[k.OwnerID]
		if !ok {
			unresolved++
			continue
		}
		k.OwnerName, k.OwnerEmail = o.name, o.email
	}
	return unresolved
}
