package provider

import (
	"context"

	"github.com/mdfranz/provaud/internal/model"
)

// TargetMeta identifies the target and organization for normalizing records.
type TargetMeta struct {
	Target   string
	Provider string
	OrgID    string
}

// ContainerLister lists containers (workspaces or projects).
type ContainerLister interface {
	ListContainers(ctx context.Context, meta TargetMeta) ([]model.Container, error)
}

// PrincipalLister lists organization principals and invites.
type PrincipalLister interface {
	ListPrincipals(ctx context.Context, meta TargetMeta) ([]model.Principal, error)
	ListInvites(ctx context.Context, meta TargetMeta) ([]model.Invite, error)
}

// SpendControlLister lists organization and container spend controls / rate limits.
type SpendControlLister interface {
	ListSpendControls(ctx context.Context, meta TargetMeta, containerIDs []string) ([]model.SpendControl, error)
}
