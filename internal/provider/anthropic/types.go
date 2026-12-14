package anthropic

import "time"

// Organization is the account an Admin key belongs to.
type Organization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Key is an API key as listed by /api_keys. It never contains the secret.
type Key struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      *time.Time `json:"expires_at"`
	PartialKeyHint string     `json:"partial_key_hint"`
	CreatedBy      *Actor     `json:"created_by"`
	// Principal is who the key acts as; nil for workspace keys.
	Principal *Actor `json:"principal"`
	Scope     struct {
		Type        string `json:"type"`
		WorkspaceID string `json:"workspace_id"`
	} `json:"scope"`
}

// Actor is a user or service account. created_by sets ID; principal sets
// UserID or ServiceAccountID.
type Actor struct {
	Type             string `json:"type"`
	ID               string `json:"id"`
	UserID           string `json:"user_id"`
	ServiceAccountID string `json:"service_account_id"`
}

// Workspace is an Anthropic workspace.
type Workspace struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	CreatedAt  *time.Time `json:"created_at"`
	ArchivedAt *time.Time `json:"archived_at"`
}

// User is an organization member returned by /v1/organizations/users.
type User struct {
	ID      string     `json:"id"`
	Type    string     `json:"type"`
	Email   string     `json:"email"`
	Name    string     `json:"name"`
	Role    string     `json:"role"`
	AddedAt *time.Time `json:"added_at"`
}

// Invite is an organization invitation returned by /v1/organizations/invites.
type Invite struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Email      string     `json:"email"`
	Role       string     `json:"role"`
	Status     string     `json:"status"`
	InvitedAt  *time.Time `json:"invited_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	AcceptedAt *time.Time `json:"accepted_at"`
}

// RateLimitValue is one limit within an organization or workspace rate-limit rule.
type RateLimitValue struct {
	Type     string `json:"type"`
	Value    int64  `json:"value"`
	OrgLimit *int64 `json:"org_limit"`
	Source   *struct {
		Type string `json:"type"`
	} `json:"source"`
}

// RateLimit is an organization or workspace rate-limit rule.
type RateLimit struct {
	ID          string           `json:"id"`
	RateLimitID string           `json:"rate_limit_id"`
	WorkspaceID string           `json:"workspace_id"`
	Type        string           `json:"type"`
	GroupType   string           `json:"group_type"`
	Models      []string         `json:"models"`
	Limits      []RateLimitValue `json:"limits"`
}
