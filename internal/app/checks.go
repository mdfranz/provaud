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
	CheckNoExpiry      = "no-expiry"
	CheckNoLimit       = "no-limit"
	CheckBYOKUnlimited = "byok-uncapped"
	CheckStale         = "stale"
	CheckOld           = "old"
	CheckDisabled      = "disabled"
	CheckExpired       = "expired"
	CheckExpiring      = "expiring"
	CheckDuplicateName = "duplicate-name"
)

// lastUsedSince is the earliest use OpenRouter records in last_used_at. A null
// value only rules out use since then.
var lastUsedSince = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

// audit runs every check and orders keys worst first.
func audit(keys []model.Key, th model.Thresholds, now time.Time) []model.AuditedKey {
	names := map[string]int{}
	for _, k := range keys {
		names[k.Name]++
	}
	out := make([]model.AuditedKey, 0, len(keys))
	for _, k := range keys {
		f := check(k, th, now)
		if n := names[k.Name]; n > 1 {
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
	if k.ExpiresAt != nil {
		if left := k.ExpiresAt.Sub(now); left <= time.Duration(th.ExpiryDays)*day {
			// A stale key can simply lapse; one in use needs a replacement.
			sev := model.Medium
			if stale {
				sev = model.Low
			}
			// Round up, so a key with hours left does not read as 0 days.
			add(CheckExpiring, sev, fmt.Sprintf("expires within %d days", int((left+day-1)/day)))
		}
	}
	switch {
	case k.SpendLimitUSD == nil:
		add(CheckNoLimit, model.High, "no spend limit")
	case !k.LimitHasBYOK && k.BYOKUsageUSD > 0:
		add(CheckBYOKUnlimited, model.Medium, "BYOK usage does not count against the limit")
	}
	if age := now.Sub(k.CreatedAt); age > time.Duration(th.MaxAgeDays)*day {
		add(CheckOld, model.Medium, fmt.Sprintf("created %d days ago", int(age/day)))
	}
	return f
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
