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
