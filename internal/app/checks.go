package app

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mdfranz/provaud/internal/model"
)

// Check names.
const (
	CheckNoExpiry         = "no-expiry"
	CheckNoLimit          = "no-limit"
	CheckBYOKUnlimited    = "byok-uncapped"
	CheckStale            = "stale"
	CheckOld              = "old"
	CheckDisabled         = "disabled"
	CheckInactive         = "inactive"
	CheckExpired          = "expired"
	CheckExpiring         = "expiring"
	CheckDuplicateName    = "duplicate-name"
	CheckOrphaned         = "orphaned"
	CheckDefaultWorkspace = "default-workspace"
	CheckExcessAdmins     = "excess-admins"
	CheckStaleInvite      = "stale-invite"
)

// lastUsedSince is the earliest use OpenRouter records in last_used_at. A null
// value only rules out use since then.
var lastUsedSince = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

// checker returns the findings for one key.
type checker func(model.Key, model.Thresholds, time.Time) []model.Finding

// audit runs the checks and orders keys worst first. Duplicate names are
// counted among named keys that have neither been archived nor deleted.
func audit(keys []model.Key, check checker, th model.Thresholds, now time.Time) []model.AuditedKey {
	countName := func(k model.Key) bool {
		return k.Name != "" && k.Status != model.StatusArchived && k.Status != model.StatusDeleted
	}
	names := map[string]int{}
	for _, k := range keys {
		if countName(k) {
			names[k.Name]++
		}
	}
	out := make([]model.AuditedKey, 0, len(keys))
	for _, k := range keys {
		f := check(k, th, now)
		if n := names[k.Name]; n > 1 && countName(k) {
			f = append(f, model.Finding{Check: CheckDuplicateName, Severity: model.Low, Detail: fmt.Sprintf("%d keys share this name", n)})
		}
		slices.SortStableFunc(f, func(a, b model.Finding) int { return b.Severity.Rank() - a.Severity.Rank() })
		out = append(out, model.AuditedKey{Key: k, Findings: f})
	}
	slices.SortStableFunc(out, func(a, b model.AuditedKey) int {
		if d := worst(b) - worst(a); d != 0 {
			return d
		}
		if d := len(b.Findings) - len(a.Findings); d != 0 {
			return d
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

func worst(k model.AuditedKey) int {
	if len(k.Findings) == 0 {
		return 0
	}
	return k.Findings[0].Severity.Rank()
}

// check returns the findings for one key. A disabled or expired key cannot
// spend, so it is only reported for cleanup.
func check(k model.Key, th model.Thresholds, now time.Time) []model.Finding {
	f := []model.Finding{}
	add := func(name string, sev model.Severity, detail string) {
		f = append(f, model.Finding{Check: name, Severity: sev, Detail: detail})
	}
	switch k.Status {
	case model.StatusDisabled:
		add(CheckDisabled, model.Low, "disabled; delete if no longer needed")
		return f
	case model.StatusExpired:
		add(CheckExpired, model.Low, "expired; delete")
		return f
	}

	stale, detail := staleness(k, time.Duration(th.StaleDays)*day, now)
	if stale {
		sev := model.Medium
		if k.ExpiresAt == nil {
			sev = model.High
		}
		add(CheckStale, sev, detail)
	}
	if k.ExpiresAt == nil {
		add(CheckNoExpiry, model.Medium, "never expires")
	}
	if detail, soon := expiringSoon(k, th, now); soon {
		// A stale key can simply lapse; one in use needs a replacement.
		sev := model.Medium
		if stale {
			sev = model.Low
		}
		add(CheckExpiring, sev, detail)
	}
	switch {
	case k.SpendLimitUSD == nil:
		add(CheckNoLimit, model.High, "no spend limit")
	case !k.LimitHasBYOK && k.BYOKUsageUSD != nil && *k.BYOKUsageUSD > 0:
		add(CheckBYOKUnlimited, model.Medium, "BYOK usage does not count against the limit")
	}
	if detail, old := tooOld(k, th, now); old {
		add(CheckOld, model.Medium, detail)
	}
	return f
}

// expiringSoon rounds up, so a key with hours left does not read as 0 days.
func expiringSoon(k model.Key, th model.Thresholds, now time.Time) (string, bool) {
	if k.ExpiresAt == nil {
		return "", false
	}
	left := k.ExpiresAt.Sub(now)
	return fmt.Sprintf("expires within %d days", int((left+day-1)/day)), left <= time.Duration(th.ExpiryDays)*day
}

func tooOld(k model.Key, th model.Thresholds, now time.Time) (string, bool) {
	age := now.Sub(k.CreatedAt)
	return fmt.Sprintf("created %d days ago", int(age/day)), age > time.Duration(th.MaxAgeDays)*day
}

func staleness(k model.Key, limit time.Duration, now time.Time) (bool, string) {
	switch {
	case k.LastUsedAt != nil:
		idle := now.Sub(*k.LastUsedAt)
		return idle > limit, fmt.Sprintf("idle %d days", int(idle/day))
	case k.LastUsedSource == model.LastUsedUnavailable:
		return now.Sub(lastUsedSince) > limit, "no use recorded since 2026"
	default:
		return now.Sub(k.CreatedAt) > limit, "never used"
	}
}
