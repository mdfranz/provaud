package openrouter

import "time"

// Workspace is an OpenRouter workspace.
type Workspace struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	Slug                 string     `json:"slug"`
	CreatedAt            *time.Time `json:"created_at"`
	IncludeBYOKInBudgets bool       `json:"include_byok_in_budgets"`
}

// Key is an API key as listed by /keys. It never contains the secret; Label is
// a masked hint.
type Key struct {
	Hash               string     `json:"hash"`
	Name               string     `json:"name"`
	Label              string     `json:"label"`
	Disabled           bool       `json:"disabled"`
	Limit              *float64   `json:"limit"`
	LimitRemaining     *float64   `json:"limit_remaining"`
	LimitReset         *string    `json:"limit_reset"`
	IncludeBYOKInLimit bool       `json:"include_byok_in_limit"`
	Usage              float64    `json:"usage"`
	BYOKUsage          float64    `json:"byok_usage"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          *time.Time `json:"updated_at"`
	LastUsedAt         *time.Time `json:"last_used_at"`
	ExpiresAt          *time.Time `json:"expires_at"`
	CreatorUserID      *string    `json:"creator_user_id"`
	WorkspaceID        string     `json:"workspace_id"`
	Tags               []Tag      `json:"tags"`
}

// Tag is a custom key-value tag on a key.
type Tag struct {
	Key   string  `json:"key"`
	Value *string `json:"value"`
}

// Member is a workspace member as listed by /workspaces/{id}/members. The API
// gives a user ID and role only, never a name or email.
type Member struct {
	ID          string     `json:"id"`
	UserID      string     `json:"user_id"`
	Role        string     `json:"role"`
	WorkspaceID string     `json:"workspace_id"`
	CreatedAt   *time.Time `json:"created_at"`
}

// WorkspaceDetail is the settings of one workspace from /workspaces/{id}.
type WorkspaceDetail struct {
	ID                         string     `json:"id"`
	Name                       string     `json:"name"`
	CreatedAt                  *time.Time `json:"created_at"`
	DefaultGuardrailID         *string    `json:"default_guardrail_id"`
	IncludeBYOKInBudgets       bool       `json:"include_byok_in_budgets"`
	IOLoggingEnabled           bool       `json:"is_observability_io_logging_enabled"`
	ObservabilityBroadcast     bool       `json:"is_observability_broadcast_enabled"`
	DataDiscountLoggingEnabled bool       `json:"is_data_discount_logging_enabled"`
	DisabledServerTools        []string   `json:"disabled_server_tools"`
	IOLoggingSamplingRate      *float64   `json:"io_logging_sampling_rate"`
}

// Budgets is how many budgets a workspace has. The item shape is not known, so
// only the count is kept.
type Budgets struct {
	Count                int
	IncludeBYOKInBudgets bool
}

// OrgMember is an organization member from /organization/members, which needs
// an organization-scoped management key. ID is the user ID that workspace
// members and keys refer to.
type OrgMember struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	FirstName *string `json:"first_name"`
	LastName  *string `json:"last_name"`
	Role      string  `json:"role"`
}
