package openai

import (
	"context"
	"time"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider"
)

// ListContainers lists every project, archived ones included, as containers.
func (c *Client) ListContainers(ctx context.Context, meta provider.TargetMeta) ([]model.Container, error) {
	projects, err := c.Projects(ctx)
	if err != nil {
		return nil, err
	}
	return Containers(meta, projects), nil
}

// Containers converts listed projects. OpenAI's project objects carry no
// default flag, so IsDefault is always false.
func Containers(meta provider.TargetMeta, projects []Project) []model.Container {
	out := make([]model.Container, 0, len(projects))
	for _, p := range projects {
		c := model.Container{
			Target: meta.Target, Provider: meta.Provider, OrgID: meta.OrgID,
			ID: p.ID, Name: p.Name, Archived: p.Archived(),
		}
		if p.CreatedAt > 0 {
			t := time.Unix(p.CreatedAt, 0).UTC()
			c.CreatedAt = &t
		}
		if p.ArchivedAt != nil {
			t := time.Unix(*p.ArchivedAt, 0).UTC()
			c.ArchivedAt = &t
		}
		out = append(out, c)
	}
	return out
}

var _ provider.ContainerLister = (*Client)(nil)

// Archived reports whether the project is archived, by its status or its
// archive time.
func (p Project) Archived() bool { return p.Status == "archived" || p.ArchivedAt != nil }
