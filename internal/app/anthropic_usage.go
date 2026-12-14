package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/mdfranz/provaud/internal/model"
	"github.com/mdfranz/provaud/internal/provider/anthropic"
)

const (
	// minLookbackDays is how much history is read even for short stale windows.
	minLookbackDays = 90
	// maxLookbackDays stays just inside the API's 365-day limit.
	maxLookbackDays = 364
	// UsageLookbackMax requests as much usage history as the provider API allows.
	UsageLookbackMax = -1
)

// UsageLookbackMin returns the minimum lookback in days needed to cover
// staleDays with headroom for analytics refresh lag and day truncation.
func UsageLookbackMin(staleDays int) int {
	return staleDays + 3
}

// lookbackStart is the first day to query for a stale threshold and optional
// lookback override.
func lookbackStart(staleDays, lookbackDays int, now time.Time) time.Time {
	minNeeded := UsageLookbackMin(staleDays)
	var days int
	switch {
	case lookbackDays < 0:
		days = maxLookbackDays
	case lookbackDays > 0:
		days = min(max(lookbackDays, minNeeded), maxLookbackDays)
	default:
		// The extra days keep the whole threshold in range when it is judged as of
		// a data cutoff up to anthropic.MaxLag in the past.
		days = min(max(minLookbackDays, minNeeded), maxLookbackDays)
	}
	start := now.Truncate(day).Add(-time.Duration(days) * day)
	if start.Before(anthropic.EarliestUsage) {
		return anthropic.EarliestUsage
	}
	return start
}

// applyUsage fills in last use and cost from the analytics endpoints. When the
// organization does not offer them it leaves the keys as they were and returns
// nil with the reason.
func applyUsage(ctx context.Context, c *anthropic.Client, keys []model.Key, staleDays, lookbackDays int, now time.Time) (*model.UsageWindow, []string, string, error) {
	start := lookbackStart(staleDays, lookbackDays, now)
	// The end rounds down to a day, so ask through tomorrow to include today.
	end := now.Truncate(day).Add(day)

	usage, err := c.Usage(ctx, start, end, now)
	if refused(err) {
		return nil, nil, "usage analytics is not available to this credential", nil
	}
	if err != nil {
		return nil, nil, "", err
	}
	lastUsed := map[string]time.Time{}
	attributed := false
	for _, r := range usage.Rows {
		if r.APIKeyID == "" {
			continue
		}
		attributed = true
		at := r.End
		if at.After(now) {
			at = now
		}
		if r.Requests > 0 && at.After(lastUsed[r.APIKeyID]) {
			lastUsed[r.APIKeyID] = at
		}
	}
	// Enterprise organizations get no key IDs, which must not read as disuse.
	if len(usage.Rows) > 0 && !attributed {
		return nil, nil, "usage analytics attributes nothing to API keys", nil
	}
	window := &model.UsageWindow{Start: start, DataRefreshedAt: usage.RefreshedAt,
		CoveredThrough: usage.CoveredThrough, Complete: usage.Complete}

	cost, err := c.Cost(ctx, start, end, now)
	if err != nil && !refused(err) {
		return nil, nil, "", err
	}
	spent := map[string]float64{}
	for _, r := range cost.Rows {
		spent[r.APIKeyID] += r.AmountUSD
	}
	// A partial sum must not pass for the total over the window.
	window.CostAvailable = err == nil && cost.Complete
	var gaps []string
	switch {
	case !window.CostAvailable:
		gaps = append(gaps, "cost per key is not available for the whole window")
	case cost.CoveredThrough.Before(now):
		gaps = append(gaps, "cost per key omits usage after "+cost.CoveredThrough.UTC().Format(time.RFC3339))
	}

	for i := range keys {
		k := &keys[i]
		if at, ok := lastUsed[k.ID]; ok {
			k.LastUsedAt, k.LastUsedSource = &at, model.LastUsedInferred
		}
		if window.CostAvailable {
			usd := spent[k.ID]
			k.UsageUSD = &usd
		}
	}
	return window, gaps, "", nil
}

func refused(err error) bool {
	var apiErr *anthropic.APIError
	return errors.As(err, &apiErr) && (apiErr.Status == http.StatusForbidden || apiErr.Status == http.StatusNotFound)
}
