package openai

// Organization is the account an Admin key belongs to.
type Organization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Project contains API keys.
type Project struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	CreatedAt  int64  `json:"created_at"`  // Unix seconds
	ArchivedAt *int64 `json:"archived_at"` // Unix seconds; nil unless archived
}

// Principal is a user or service account.
type Principal struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// ProjectKeyOwner wraps the principal that owns a project key.
type ProjectKeyOwner struct {
	Type           string     `json:"type"`
	User           *Principal `json:"user"`
	ServiceAccount *Principal `json:"service_account"`
}

// ProjectKey is a project API key. Times are Unix seconds.
type ProjectKey struct {
	ID            string           `json:"id"`
	Name          string           `json:"name"`
	RedactedValue string           `json:"redacted_value"`
	Status        string           `json:"status"`
	CreatedAt     int64            `json:"created_at"`
	LastUsedAt    *int64           `json:"last_used_at"`
	ExpiresAt     *int64           `json:"expires_at"`
	DeletedAt     *int64           `json:"deleted_at"`
	Owner         *ProjectKeyOwner `json:"owner"`
}

// AdminKeyOwner is flat, unlike a project key's owner.
type AdminKeyOwner struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AdminKey is an entry in the Admin API key list. The list also returns
// project keys, told apart by RedactedValue and ID.
type AdminKey struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	RedactedValue string         `json:"redacted_value"`
	CreatedAt     int64          `json:"created_at"`
	LastUsedAt    *int64         `json:"last_used_at"`
	ExpiresAt     *int64         `json:"expires_at"`
	Owner         *AdminKeyOwner `json:"owner"`
}

// User is an organization member.
type User struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

// ServiceAccount is a project's non-human principal.
type ServiceAccount struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
}
