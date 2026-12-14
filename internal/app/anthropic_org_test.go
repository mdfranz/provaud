package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/model"
)

func TestCheckAnthropicKeyOrg(t *testing.T) {
	org := anthropicOrgContext{
		usersLoaded:       true,
		activeUsers:       map[string]bool{"user_ACTIVE": true},
		defaultWorkspaces: map[string]bool{"wrkspc_DEFAULT": true},
	}

	cases := map[string]struct {
		key       model.Key
		wantCheck string
		wantSev   model.Severity
	}{
		"active personal key with present owner": {
			key: model.Key{Status: model.StatusActive, OwnerType: "user", OwnerID: "user_ACTIVE", CreatedBy: "user_ACTIVE", CreatedByType: "user"},
		},
		"active personal key with departed owner": {
			key:       model.Key{Status: model.StatusActive, OwnerType: "user", OwnerID: "user_GONE", CreatedBy: "user_GONE", CreatedByType: "user"},
			wantCheck: CheckOrphaned,
			wantSev:   model.Medium,
		},
		"active workspace key with departed user creator": {
			key:       model.Key{Status: model.StatusActive, ContainerID: "wrkspc_DEDICATED", CreatedBy: "user_GONE", CreatedByType: "user"},
			wantCheck: CheckOrphaned,
			wantSev:   model.High,
		},
		"active service account key with departed user creator": {
			key:       model.Key{Status: model.StatusActive, OwnerType: "service_account", OwnerID: "svac_EXAMPLE", CreatedBy: "user_GONE", CreatedByType: "user"},
			wantCheck: CheckOrphaned,
			wantSev:   model.High,
		},
		"active service account key with active user creator": {
			key: model.Key{Status: model.StatusActive, OwnerType: "service_account", OwnerID: "svac_EXAMPLE", CreatedBy: "user_ACTIVE", CreatedByType: "user"},
		},
		"active key with non-user creator not falsely flagged": {
			key: model.Key{Status: model.StatusActive, ContainerID: "wrkspc_DEDICATED", CreatedBy: "apikey_ADMIN", CreatedByType: "api_key"},
		},
		"active key in default workspace": {
			key:       model.Key{Status: model.StatusActive, ContainerID: "wrkspc_DEFAULT", OwnerType: "user", OwnerID: "user_ACTIVE"},
			wantCheck: CheckDefaultWorkspace,
			wantSev:   model.Medium,
		},
		"inactive key in default workspace with departed owner skipped": {
			key: model.Key{Status: model.StatusInactive, ContainerID: "wrkspc_DEFAULT", OwnerType: "user", OwnerID: "user_GONE"},
		},
		"archived key skipped": {
			key: model.Key{Status: model.StatusArchived, ContainerID: "wrkspc_DEFAULT", CreatedBy: "user_GONE"},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := checkAnthropicKeyOrg(tc.key, org)
			if tc.wantCheck == "" {
				if len(got) != 0 {
					t.Fatalf("got findings %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0].Check != tc.wantCheck || got[0].Severity != tc.wantSev {
				t.Fatalf("got %+v, want check=%s sev=%s", got, tc.wantCheck, tc.wantSev)
			}
		})
	}
}

func TestCheckAnthropicOrg(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	d := func(days int) *time.Time {
		ts := now.Add(time.Duration(days) * day)
		return &ts
	}

	cases := map[string]struct {
		principals []model.Principal
		invites    []model.Invite
		wantChecks []string
		wantSevs   []model.Severity
	}{
		"three admins and fresh pending invite ok": {
			principals: []model.Principal{
				{ID: "u1", Role: "admin"},
				{ID: "u2", Role: "admin"},
				{ID: "u3", Role: "admin"},
				{ID: "u4", Role: "developer"},
			},
			invites: []model.Invite{
				{ID: "inv_1", Role: "developer", Status: "pending", CreatedAt: d(-2), ExpiresAt: d(19)},
				{ID: "inv_2", Role: "admin", Status: "accepted", CreatedAt: d(-15), ExpiresAt: d(6)},
			},
		},
		"excess admins and stale invites": {
			principals: []model.Principal{
				{ID: "u1", Role: "admin"},
				{ID: "u2", Role: "admin"},
				{ID: "u3", Role: "admin"},
				{ID: "u4", Role: "admin"},
			},
			invites: []model.Invite{
				{ID: "inv_admin", Role: "admin", Status: "pending", CreatedAt: d(-10), ExpiresAt: d(11)},
				{ID: "inv_dev", Role: "developer", Status: "pending", CreatedAt: d(-10), ExpiresAt: d(11)},
				{ID: "inv_expired_pending", Role: "developer", Status: "pending", CreatedAt: d(-22), ExpiresAt: d(-1)},
			},
			wantChecks: []string{CheckExcessAdmins, CheckStaleInvite, CheckStaleInvite, CheckStaleInvite},
			wantSevs:   []model.Severity{model.Medium, model.Medium, model.Low, model.Low},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := checkAnthropicOrg(tc.principals, tc.invites, now)
			var checks []string
			var sevs []model.Severity
			for _, f := range got {
				checks = append(checks, f.Check)
				sevs = append(sevs, f.Severity)
				if f.Check == CheckStaleInvite && !strings.Contains(f.Detail, "21 days") {
					t.Errorf("stale invite detail lacks 21-day expiry note: %q", f.Detail)
				}
			}
			if !slices.Equal(checks, tc.wantChecks) || !slices.Equal(sevs, tc.wantSevs) {
				t.Fatalf("got checks=%v sevs=%v, want checks=%v sevs=%v", checks, sevs, tc.wantChecks, tc.wantSevs)
			}
		})
	}
}
