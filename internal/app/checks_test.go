package app

import (
	"slices"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/model"
)

func TestCheck(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ago := func(days int) time.Time { return now.Add(-time.Duration(days) * day) }
	ptr := func(t time.Time) *time.Time { return &t }
	limit, one := 5.0, 1.0
	// healthy has no findings; each case changes one thing.
	healthy := model.Key{
		Status: model.StatusActive, CreatedAt: ago(10), LastUsedAt: ptr(ago(1)),
		LastUsedSource: model.LastUsedDirect, ExpiresAt: ptr(ago(-30)), SpendLimitUSD: &limit,
	}
	for name, tc := range map[string]struct {
		change func(*model.Key)
		want   []string
	}{
		"healthy":            {func(*model.Key) {}, nil},
		"no expiry":          {func(k *model.Key) { k.ExpiresAt = nil }, []string{"no-expiry:medium"}},
		"no limit":           {func(k *model.Key) { k.SpendLimitUSD = nil }, []string{"no-limit:high"}},
		"byok unused":        {func(k *model.Key) { k.LimitHasBYOK = false }, nil},
		"byok used":          {func(k *model.Key) { k.BYOKUsageUSD = &one }, []string{"byok-uncapped:medium"}},
		"byok counted":       {func(k *model.Key) { k.BYOKUsageUSD = &one; k.LimitHasBYOK = true }, nil},
		"idle at threshold":  {func(k *model.Key) { k.LastUsedAt = ptr(ago(30)); k.CreatedAt = ago(40) }, nil},
		"idle past":          {func(k *model.Key) { k.LastUsedAt = ptr(ago(31)); k.CreatedAt = ago(40) }, []string{"stale:medium"}},
		"idle no expiry":     {func(k *model.Key) { k.LastUsedAt = ptr(ago(31)); k.ExpiresAt = nil }, []string{"stale:high", "no-expiry:medium"}},
		"new never used":     {func(k *model.Key) { k.LastUsedAt = nil }, nil},
		"old never used":     {func(k *model.Key) { k.LastUsedAt = nil; k.CreatedAt = ago(31) }, []string{"stale:medium"}},
		"used before cutoff": {func(k *model.Key) { k.LastUsedAt = nil; k.LastUsedSource = model.LastUsedUnavailable }, []string{"stale:medium"}},
		"age at threshold":   {func(k *model.Key) { k.CreatedAt = ago(90) }, nil},
		"age past":           {func(k *model.Key) { k.CreatedAt = ago(91) }, []string{"old:medium"}},
		"expiry at window":   {func(k *model.Key) { k.ExpiresAt = ptr(ago(-14)) }, []string{"expiring:medium"}},
		"expiry past window": {func(k *model.Key) { k.ExpiresAt = ptr(ago(-14).Add(time.Second)) }, nil},
		"expiring and stale": {func(k *model.Key) { k.ExpiresAt = ptr(ago(-7)); k.LastUsedAt = ptr(ago(31)); k.CreatedAt = ago(40) }, []string{"stale:medium", "expiring:low"}},
		"disabled":           {func(k *model.Key) { k.Status = model.StatusDisabled; k.SpendLimitUSD = nil }, []string{"disabled:low"}},
		"expired":            {func(k *model.Key) { k.Status = model.StatusExpired; k.ExpiresAt = nil }, []string{"expired:low"}},
	} {
		t.Run(name, func(t *testing.T) {
			k := healthy
			tc.change(&k)
			var got []string
			for _, f := range check(k, model.Thresholds{StaleDays: 30, MaxAgeDays: 90, ExpiryDays: 14}, now) {
				got = append(got, f.Check+":"+string(f.Severity))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAuditOrderAndDuplicates(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	limit := 1.0
	later := now.Add(30 * day)
	k := func(name string, limit *float64) model.Key {
		return model.Key{Name: name, Status: model.StatusActive, CreatedAt: now, ExpiresAt: &later, SpendLimitUSD: limit}
	}
	got := audit([]model.Key{k("b", &limit), k("z", nil), k("a", &limit), k("a", &limit)}, check, model.Thresholds{StaleDays: 30, MaxAgeDays: 90}, now)
	var names []string
	for _, a := range got {
		names = append(names, a.Name)
	}
	if !slices.Equal(names, []string{"z", "a", "a", "b"}) || got[1].Findings[0].Check != CheckDuplicateName || len(got[3].Findings) != 0 {
		t.Errorf("order %v: %+v", names, got)
	}
}
