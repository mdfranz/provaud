package anthropic

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"time"

	"github.com/mdfranz/provaud/internal/provider"
)

const (
	analyticsBeta = "analytics-usage-cost-2026-08-24"
	maxSpan       = 31 * 24 * time.Hour
)

// EarliestUsage is the first day the analytics endpoints accept.
var EarliestUsage = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Activity is one key's requests or cost in one day.
type Activity struct {
	APIKeyID  string // empty for requests made without an API key
	Start     time.Time
	End       time.Time
	Requests  int64
	AmountUSD float64
}

// Report is the activity found over a range.
type Report struct {
	Rows []Activity
	// Complete is false when the data has not been refreshed far enough to
	// speak for the whole range.
	Complete bool
	// CoveredThrough is how far the data reaches without a gap from the start
	// of the range, never past now. Later activity may be missing.
	CoveredThrough time.Time
	// RefreshedAt says how current the data is: the newest refresh time
	// reported, or nil if any part of the range had no data available. Older
	// spans carry older times, which Complete accounts for span by span.
	RefreshedAt *time.Time
}

// MaxLag is how far behind the present the data may be and still be complete.
const MaxLag = 48 * time.Hour

// Usage returns daily requests per key from start until end.
func (c *Client) Usage(ctx context.Context, start, end, now time.Time) (Report, error) {
	return c.report(ctx, "/v1/organizations/analytics/usage", start, end, now)
}

// Cost returns daily cost per key from start until end.
func (c *Client) Cost(ctx context.Context, start, end, now time.Time) (Report, error) {
	return c.report(ctx, "/v1/organizations/analytics/cost", start, end, now)
}

type row struct {
	StartingAt time.Time `json:"starting_at"`
	EndingAt   time.Time `json:"ending_at"`
	Group      *struct {
		APIKeyID *string `json:"api_key_id"`
	} `json:"group"`
	Usage *struct {
		Requests int64 `json:"requests"`
	} `json:"usage"`
	Cost *struct {
		Amount   string `json:"amount"`
		Currency string `json:"currency"`
	} `json:"cost"`
}

// report splits the range into the spans the API accepts.
func (c *Client) report(ctx context.Context, path string, start, end, now time.Time) (Report, error) {
	out := Report{Complete: true, CoveredThrough: start}
	missing, gap := false, false
	for from := start; from.Before(end); from = from.Add(maxSpan) {
		to := from.Add(maxSpan)
		if to.After(end) {
			to = end
		}
		// The newest span can only be as fresh as the collection lag allows.
		need := now.Add(-MaxLag)
		if to.Before(need) {
			need = to
		}
		q := url.Values{
			"starting_at":       {from.UTC().Format(time.RFC3339)},
			"ending_at":         {to.UTC().Format(time.RFC3339)},
			"time_bucket_width": {"1d"},
			"group_by[]":        {"api_key_id"},
			"order_by":          {"time"},
			"order":             {"asc"},
			"limit":             {"1000"},
		}
		refreshed, err := c.pages(ctx, path, q, &out.Rows)
		if err != nil {
			return Report{}, err
		}
		switch {
		case refreshed == nil:
			missing, out.Complete = true, false
		case refreshed.Before(need):
			out.Complete = false
		}
		if !gap {
			through := from
			if refreshed != nil && refreshed.After(from) {
				through = *refreshed
			}
			if through.Before(to) {
				gap = true
			} else {
				through = to
			}
			if through.After(now) {
				through = now
			}
			out.CoveredThrough = through
		}
		if refreshed != nil && (out.RefreshedAt == nil || refreshed.After(*out.RefreshedAt)) {
			out.RefreshedAt = refreshed
		}
	}
	if missing {
		out.RefreshedAt = nil
	}
	return out, nil
}

// pages reads every page of one span and returns its oldest refresh time, or
// nil if any page had none.
func (c *Client) pages(ctx context.Context, path string, q url.Values, rows *[]Activity) (*time.Time, error) {
	var oldest *time.Time
	missing := false
	seen := map[string]bool{}
	for range maxPages {
		var page struct {
			Data        *[]row     `json:"data"`
			HasMore     *bool      `json:"has_more"`
			NextPage    string     `json:"next_page"`
			RefreshedAt *time.Time `json:"data_refreshed_at"`
		}
		if err := c.analytics.Get(ctx, path, q, &page); err != nil {
			return nil, err
		}
		if page.Data == nil || page.HasMore == nil {
			return nil, errors.New("anthropic: analytics response has no data or has_more field")
		}
		for _, r := range *page.Data {
			a, err := activity(r)
			if err != nil {
				return nil, err
			}
			*rows = append(*rows, a)
		}
		switch t := page.RefreshedAt; {
		case t == nil:
			missing = true
		case oldest == nil || t.Before(*oldest):
			oldest = t
		}
		if !*page.HasMore {
			if missing {
				return nil, nil
			}
			return oldest, nil
		}
		if page.NextPage == "" || seen[page.NextPage] {
			return nil, errors.New("anthropic: analytics pagination cursor did not advance")
		}
		seen[page.NextPage] = true
		q.Set("page", page.NextPage)
	}
	return nil, errors.New("anthropic: too many pages")
}

func activity(r row) (Activity, error) {
	if r.Group == nil || r.StartingAt.IsZero() || r.EndingAt.IsZero() || (r.Usage == nil && r.Cost == nil) {
		return Activity{}, errors.New("anthropic: analytics row is incomplete")
	}
	a := Activity{Start: r.StartingAt, End: r.EndingAt}
	if r.Group.APIKeyID != nil {
		a.APIKeyID = provider.Clean(*r.Group.APIKeyID)
	}
	if r.Usage != nil {
		a.Requests = r.Usage.Requests
	}
	if r.Cost != nil {
		if r.Cost.Currency != "USD" {
			return Activity{}, fmt.Errorf("anthropic: cost is in %q, not USD", provider.Clean(r.Cost.Currency))
		}
		// The amount is a decimal string in cents.
		cents, err := strconv.ParseFloat(r.Cost.Amount, 64)
		if err != nil || math.IsNaN(cents) || math.IsInf(cents, 0) {
			return Activity{}, errors.New("anthropic: cost amount is not a number")
		}
		a.AmountUSD = cents / 100
	}
	return a, nil
}
