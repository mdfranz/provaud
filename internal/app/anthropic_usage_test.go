package app

import (
	"testing"
	"time"
)

func TestLookbackStart(t *testing.T) {
	dec2026 := time.Date(2026, 12, 1, 15, 30, 0, 0, time.UTC)
	jun2027 := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)

	cases := map[string]struct {
		staleDays    int
		lookbackDays int
		now          time.Time
		want         time.Time
	}{
		"default with 30-day stale threshold": {
			staleDays: 30, lookbackDays: 0, now: dec2026,
			want: time.Date(2026, 9, 2, 0, 0, 0, 0, time.UTC),
		},
		"default with 100-day stale threshold": {
			staleDays: 100, lookbackDays: 0, now: dec2026,
			want: time.Date(2026, 8, 20, 0, 0, 0, 0, time.UTC),
		},
		"explicit 180-day lookback": {
			staleDays: 30, lookbackDays: 180, now: dec2026,
			want: time.Date(2026, 6, 4, 0, 0, 0, 0, time.UTC),
		},
		"explicit 45-day lookback shorter than default": {
			staleDays: 30, lookbackDays: 45, now: dec2026,
			want: time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC),
		},
		"explicit lookback below stale minimum is raised": {
			staleDays: 30, lookbackDays: 10, now: dec2026,
			want: time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC),
		},
		"max hits 2026-01-01 floor": {
			staleDays: 30, lookbackDays: UsageLookbackMax, now: dec2026,
			want: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		"explicit 364 hits 2026-01-01 floor": {
			staleDays: 30, lookbackDays: 364, now: dec2026,
			want: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		"max caps at 364 days in 2027": {
			staleDays: 30, lookbackDays: UsageLookbackMax, now: jun2027,
			want: time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC),
		},
		"explicit 400 caps at 364 days in 2027": {
			staleDays: 30, lookbackDays: 400, now: jun2027,
			want: time.Date(2026, 6, 2, 0, 0, 0, 0, time.UTC),
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := lookbackStart(tc.staleDays, tc.lookbackDays, tc.now)
			if !got.Equal(tc.want) {
				t.Errorf("lookbackStart(%d, %d, %v) = %v, want %v",
					tc.staleDays, tc.lookbackDays, tc.now, got, tc.want)
			}
		})
	}
}
