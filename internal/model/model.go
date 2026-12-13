// Package model holds provider-neutral types.
package model

import "time"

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
	StatusDisabled = "disabled"
	StatusExpired  = "expired"
)

// Sources of LastUsedAt.
const (
	LastUsedDirect      = "direct"
	LastUsedUnavailable = "unavailable"
)

// Key is a normalized API key. It never holds the secret.
type Key struct {
	Target         string     `json:"target"`
	Provider       string     `json:"provider"`
	ID             string     `json:"key_id"`
	Name           string     `json:"name"`
	Hint           string     `json:"key_hint,omitempty"`
	Class          string     `json:"key_class"`
	ContainerID    string     `json:"container_id,omitempty"`
	ContainerName  string     `json:"container_name,omitempty"`
	CreatedBy      string     `json:"created_by,omitempty"`
	Status         string     `json:"status"`
	Disabled       bool       `json:"disabled"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	LastUsedSource string     `json:"last_used_source"`
	ExpiresAt      *time.Time `json:"expires_at"`
	SpendLimitUSD  *float64   `json:"spend_limit_usd"`
	LimitReset     string     `json:"limit_reset,omitempty"`
	LimitHasBYOK   bool       `json:"limit_includes_byok"`
	UsageUSD       float64    `json:"usage_usd"`
	BYOKUsageUSD   float64    `json:"byok_usage_usd"`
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
}

// SnapshotKey is the normalized key configuration used for historical diffs.
type SnapshotKey struct {
	ID            string     `json:"key_id"`
	Name          string     `json:"name"`
	ContainerID   string     `json:"container_id"`
	Disabled      bool       `json:"disabled"`
	ExpiresAt     *time.Time `json:"expires_at"`
	SpendLimitUSD *float64   `json:"spend_limit_usd"`
	LimitReset    string     `json:"limit_reset"`
	LimitHasBYOK  bool       `json:"limit_includes_byok"`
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

// Report is the result of auditing one target.
type Report struct {
	Target      string        `json:"target"`
	Provider    string        `json:"provider"`
	GeneratedAt time.Time     `json:"generated_at"`
	Thresholds  Thresholds    `json:"thresholds"`
	Coverage    Coverage      `json:"coverage"`
	Keys        []AuditedKey  `json:"keys"`
	Changes     *SnapshotDiff `json:"changes,omitempty"`
}
