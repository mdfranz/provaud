// Package model holds provider-neutral types.
package model

import (
	"encoding/json"
	"time"
)

// Coverage says how much of an account a collection could see.
type Coverage struct {
	// Partial is true when the credential could not see the whole account.
	Partial bool `json:"partial"`
	// Reason explains a partial collection.
	Reason string `json:"reason,omitempty"`
	// Gaps lists what this collection can never show.
	Gaps []string `json:"gaps"`
	// WorkspaceIDs are the workspaces known to be covered, including empty ones.
	WorkspaceIDs []string `json:"workspace_ids"`
}

// Key statuses.
const (
	StatusActive   = "active"
	StatusInactive = "inactive"
	StatusDisabled = "disabled"
	StatusArchived = "archived"
	StatusExpired  = "expired"
	StatusDeleted  = "deleted" // still listed, permanently unusable
	StatusUnknown  = "unknown"
)

// Sources of LastUsedAt.
const (
	LastUsedDirect         = "direct"
	LastUsedInferred       = "inferred" // the end of the latest day with usage
	LastUsedUnavailable    = "unavailable"
	LastUsedCarriedForward = "carried_forward" // retained from an earlier snapshot after the provider stopped returning it
)

// Key is a normalized API key. It never holds the secret.
type Key struct {
	Target         string     `json:"target"`
	Provider       string     `json:"provider"`
	OrgID          string     `json:"org_id,omitempty"`
	ID             string     `json:"key_id"`
	Name           string     `json:"name"`
	Hint           string     `json:"key_hint,omitempty"`
	Class          string     `json:"key_class"`
	ContainerID    string     `json:"container_id,omitempty"`
	ContainerName  string     `json:"container_name,omitempty"`
	CreatedBy      string     `json:"created_by,omitempty"`
	CreatedByType  string     `json:"created_by_type,omitempty"`
	OwnerID        string     `json:"owner_id,omitempty"`
	OwnerType      string     `json:"owner_type,omitempty"`
	Status         string     `json:"status"`
	Disabled       bool       `json:"disabled"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	LastUsedSource string     `json:"last_used_source"`
	ExpiresAt      *time.Time `json:"expires_at"`
	SpendLimitUSD  *float64   `json:"spend_limit_usd"`
	LimitReset     string     `json:"limit_reset,omitempty"`
	LimitHasBYOK   bool       `json:"limit_includes_byok"`
	UsageUSD       *float64   `json:"usage_usd"`      // nil when not reported
	BYOKUsageUSD   *float64   `json:"byok_usage_usd"` // nil when not reported
	Tags           []string   `json:"tags,omitempty"`
}

// Severity ranks a finding.
type Severity string

// Severities, highest first.
const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
)

// Rank orders severities; larger is worse.
func (s Severity) Rank() int {
	switch s {
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// Finding is one problem with one key.
type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail"`
}

// AuditedKey is a key with its findings.
type AuditedKey struct {
	Key
	Findings []Finding `json:"findings"`
}

// Thresholds are the policy values the checks used.
type Thresholds struct {
	StaleDays  int `json:"stale_days"`
	MaxAgeDays int `json:"max_age_days"`
	ExpiryDays int `json:"expiry_days"`
	// NoStale means the provider has no last-use data, so StaleDays was unused.
	NoStale bool `json:"-"`
}

// MarshalJSON omits stale_days when no stale check ran.
func (t Thresholds) MarshalJSON() ([]byte, error) {
	type plain Thresholds
	if t.NoStale {
		return json.Marshal(struct {
			MaxAgeDays int `json:"max_age_days"`
			ExpiryDays int `json:"expiry_days"`
		}{t.MaxAgeDays, t.ExpiryDays})
	}
	return json.Marshal(plain(t))
}

// SnapshotKey is a key's normalized record saved in snapshot history (without
// per-key usage or cost).
type SnapshotKey struct {
	Target         string     `json:"target,omitempty"`
	Provider       string     `json:"provider,omitempty"`
	OrgID          string     `json:"org_id,omitempty"`
	ID             string     `json:"key_id"`
	Name           string     `json:"name"`
	Hint           string     `json:"key_hint,omitempty"`
	Class          string     `json:"key_class,omitempty"`
	ContainerID    string     `json:"container_id"`
	ContainerName  string     `json:"container_name,omitempty"`
	CreatedBy      string     `json:"created_by,omitempty"`
	CreatedByType  string     `json:"created_by_type,omitempty"`
	OwnerID        string     `json:"owner_id,omitempty"`
	OwnerType      string     `json:"owner_type,omitempty"`
	Status         string     `json:"status,omitempty"`
	Disabled       bool       `json:"disabled"`
	CreatedAt      time.Time  `json:"created_at,omitzero"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	LastUsedSource string     `json:"last_used_source,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at"`
	SpendLimitUSD  *float64   `json:"spend_limit_usd"`
	LimitReset     string     `json:"limit_reset"`
	LimitHasBYOK   bool       `json:"limit_includes_byok"`
	Tags           []string   `json:"tags,omitempty"`
	Findings       []Finding  `json:"findings,omitempty"`
}

// KeyChange records an update to an existing key.
type KeyChange struct {
	Before SnapshotKey `json:"before"`
	After  SnapshotKey `json:"after"`
	Fields []string    `json:"fields"`
}

// States of a snapshot comparison.
const (
	SnapshotNoBaseline = "no_baseline"
	SnapshotSkipped    = "skipped"
	SnapshotCompared   = "compared"
)

// SnapshotDiff reports the comparison with the previous saved audit.
type SnapshotDiff struct {
	Status     string        `json:"status"`
	Reason     string        `json:"reason,omitempty"`
	BaselineAt *time.Time    `json:"baseline_at,omitempty"`
	New        []SnapshotKey `json:"new"`
	Vanished   []SnapshotKey `json:"vanished"`
	Changed    []KeyChange   `json:"changed"`
	Note       string        `json:"note"`
}

// UsageWindow is the usage data that LastUsedAt and UsageUSD were inferred from.
type UsageWindow struct {
	Start time.Time `json:"start"`
	// DataRefreshedAt is nil when part of the window had no data.
	DataRefreshedAt *time.Time `json:"data_refreshed_at"`
	// CoveredThrough is how far the usage data reaches without a gap. Stale
	// findings are judged as of this time, not GeneratedAt.
	CoveredThrough time.Time `json:"covered_through"`
	// Complete means the data can show that a key was not used.
	Complete      bool `json:"complete"`
	CostAvailable bool `json:"cost_available"`
}

// Posture describes how far the account can be audited and how risky the audit
// credential itself is.
type Posture struct {
	// AuditLogEnabled is nil when it could not be determined.
	AuditLogEnabled    *bool     `json:"audit_log_enabled"`
	CredentialType     string    `json:"audit_credential_type"`
	CredentialReadOnly bool      `json:"audit_credential_read_only"`
	Findings           []Finding `json:"findings"`
}

// Container is a normalized workspace or project.
type Container struct {
	Target     string     `json:"target"`
	Provider   string     `json:"provider"`
	OrgID      string     `json:"org_id,omitempty"`
	ID         string     `json:"container_id"`
	Name       string     `json:"name"`
	IsDefault  bool       `json:"is_default"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	ArchivedAt *time.Time `json:"archived_at,omitempty"`
	// Archived is set by providers that report archival as a status, which
	// may come without a time.
	Archived bool `json:"archived,omitempty"`
	// Settings are posture flags the provider reports for the container.
	Settings map[string]bool `json:"settings,omitempty"`
}

// Principal is a normalized organization user or service account.
type Principal struct {
	Target   string     `json:"target"`
	Provider string     `json:"provider"`
	OrgID    string     `json:"org_id,omitempty"`
	ID       string     `json:"principal_id"`
	Type     string     `json:"principal_type"`
	Email    string     `json:"email,omitempty"`
	Name     string     `json:"name,omitempty"`
	Role     string     `json:"role,omitempty"`
	Status   string     `json:"status,omitempty"`
	AddedAt  *time.Time `json:"added_at,omitempty"`
	// ContainerID is set when the principal belongs to one workspace.
	ContainerID string `json:"container_id,omitempty"`
	// KeyCount is how many listed keys this principal created; nil when unknown.
	KeyCount *int `json:"key_count,omitempty"`
}

// Invite is a normalized pending, accepted, or expired organization invitation.
type Invite struct {
	Target     string     `json:"target"`
	Provider   string     `json:"provider"`
	OrgID      string     `json:"org_id,omitempty"`
	ID         string     `json:"invite_id"`
	Email      string     `json:"email,omitempty"`
	Role       string     `json:"role,omitempty"`
	Status     string     `json:"status"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
}

// RateLimitEntry is one rate-limit value within a spend control.
type RateLimitEntry struct {
	Type     string `json:"type"`
	Value    int64  `json:"value"`
	OrgLimit *int64 `json:"org_limit,omitempty"`
	Source   string `json:"source,omitempty"`
}

// SpendControl is a normalized rate-limit or spend-control rule.
type SpendControl struct {
	Target     string           `json:"target"`
	Provider   string           `json:"provider"`
	OrgID      string           `json:"org_id,omitempty"`
	ID         string           `json:"control_id,omitempty"`
	ScopeLevel string           `json:"scope_level"`
	ScopeID    string           `json:"scope_id,omitempty"`
	GroupType  string           `json:"group_type,omitempty"`
	Models     []string         `json:"models,omitempty"`
	RateLimits []RateLimitEntry `json:"rate_limits,omitempty"`
}

// Report is the result of auditing one target.
type Report struct {
	Target        string         `json:"target"`
	Provider      string         `json:"provider"`
	OrgID         string         `json:"org_id,omitempty"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Thresholds    Thresholds     `json:"thresholds"`
	Coverage      Coverage       `json:"coverage"`
	Keys          []AuditedKey   `json:"keys"`
	Containers    []Container    `json:"containers,omitempty"`
	Principals    []Principal    `json:"principals,omitempty"`
	Invites       []Invite       `json:"invites,omitempty"`
	SpendControls []SpendControl `json:"spend_controls,omitempty"`
	OrgFindings   []Finding      `json:"org_findings,omitempty"`
	Changes       *SnapshotDiff  `json:"changes,omitempty"`
	Posture       *Posture       `json:"posture,omitempty"`
	Usage         *UsageWindow   `json:"usage_window,omitempty"`
}

// TargetResult is the outcome of auditing one target in a multi-target run.
type TargetResult struct {
	Target   string  `json:"target"`
	Provider string  `json:"provider"`
	Report   *Report `json:"report,omitempty"`
	Error    string  `json:"error,omitempty"`
}

// MultiReport is the result of auditing multiple targets in one run.
type MultiReport struct {
	GeneratedAt time.Time      `json:"generated_at"`
	Targets     []TargetResult `json:"targets"`
}
