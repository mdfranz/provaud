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
