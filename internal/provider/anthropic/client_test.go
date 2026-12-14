package anthropic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/secrets"
	"github.com/mdfranz/provaud/internal/testanthropic"
)

func client(t *testing.T, url string) *Client {
	t.Helper()
	c, err := New(secrets.New(testanthropic.Key), Options{
		BaseURL: url, Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRejectsOtherKeys(t *testing.T) {
	for _, key := range []string{"sk-ant-api03-EXAMPLE", "sk-ant-api01-EXAMPLE", "EXAMPLE"} {
		_, err := New(secrets.New(key), Options{})
		if err == nil || strings.Contains(err.Error(), key) {
			t.Errorf("New(%q) error = %v", key, err)
		}
	}
}

func TestAPIKeysPaginates(t *testing.T) {
	s := testanthropic.New(t)
	s.PageSize = 2
	for _, id := range []string{"key_EXAMPLE_1", "key_EXAMPLE_2", "key_EXAMPLE_3", "key_EXAMPLE_4", "key_EXAMPLE_5"} {
		s.Keys = append(s.Keys, map[string]any{"id": id, "name": "example\x1b\nname"})
	}
	s.Fail["/v1/organizations/api_keys"] = []int{http.StatusTooManyRequests, 529}
	keys, err := client(t, s.URL).APIKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 5 || keys[4].ID != "key_EXAMPLE_5" || keys[0].Name != "example name" {
		t.Errorf("keys: %+v", keys)
	}
	requests := s.Requests()
	if len(requests) != 5 || !strings.Contains(requests[4], "after_id=key_EXAMPLE_4") {
		t.Errorf("requests: %q", requests)
	}
	for _, r := range requests {
		if strings.Contains(r, "workspace_id") {
			t.Errorf("workspace filter hides organization-scoped keys: %s", r)
		}
	}
}

func TestAPIKeysRequiresHasMore(t *testing.T) {
	for _, broken := range []string{"omit", "null"} {
		s := testanthropic.New(t)
		s.Keys = []map[string]any{{"id": "key_EXAMPLE_1"}, {"id": "key_EXAMPLE_2"}}
		s.PageSize, s.HasMore = 1, broken
		keys, err := client(t, s.URL).APIKeys(context.Background())
		if err == nil {
			t.Errorf("%s has_more: accepted a partial list of %d keys", broken, len(keys))
		}
	}
}

// Each span is judged by its own refresh time, which is older for older spans.
func TestUsageRefreshTimes(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	start := now.AddDate(0, 0, -90)
	for name, tc := range map[string]struct {
		lag      time.Duration // refresh time of each span, after its end
		complete bool
	}{
		"refreshed after each span":  {time.Hour, true},
		"refreshed before span ends": {-72 * time.Hour, false},
	} {
		t.Run(name, func(t *testing.T) {
			newest := time.Time{}
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				end, err := time.Parse(time.RFC3339, r.URL.Query().Get("ending_at"))
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				refreshed := end.Add(tc.lag)
				if refreshed.After(newest) {
					newest = refreshed
				}
				_, _ = fmt.Fprintf(w, `{"data":[],"has_more":false,"data_refreshed_at":%q}`, refreshed.Format(time.RFC3339))
			}))
			defer s.Close()
			got, err := client(t, s.URL).Usage(context.Background(), start, now, now)
			if err != nil {
				t.Fatal(err)
			}
			if got.Complete != tc.complete || got.RefreshedAt == nil || !got.RefreshedAt.Equal(newest) {
				t.Errorf("complete %v, refreshed %v, want %v and %v", got.Complete, got.RefreshedAt, tc.complete, newest)
			}
			// A span that falls short ends the coverage, however fresh later ones are.
			through := now
			if !tc.complete {
				through = start.Add(maxSpan).Add(tc.lag)
			}
			if !got.CoveredThrough.Equal(through) {
				t.Errorf("covered through %v, want %v", got.CoveredThrough, through)
			}
		})
	}
}

func TestAPIKeysRejectsRepeats(t *testing.T) {
	s := testanthropic.New(t)
	s.Keys = []map[string]any{{"id": "key_EXAMPLE"}, {"id": "key_EXAMPLE"}}
	if _, err := client(t, s.URL).APIKeys(context.Background()); err == nil {
		t.Error("a repeated key was accepted")
	}
}

func TestErrorRedactsKey(t *testing.T) {
	s := testanthropic.New(t)
	s.Fail["/v1/organizations/me"] = []int{http.StatusForbidden}
	_, err := client(t, s.URL).Organization(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || strings.Contains(err.Error(), testanthropic.Key) {
		t.Errorf("error = %v", err)
	}
}

func TestOrgEndpointsPaginateAndNormalize(t *testing.T) {
	s := testanthropic.New(t)
	s.PageSize = 1
	s.Workspaces = []map[string]any{
		{"id": "wrkspc_EXAMPLE_1", "type": "workspace", "name": "Prod\x1bWS", "created_at": "2026-01-01T00:00:00Z", "archived_at": nil},
		{"id": "wrkspc_EXAMPLE_2", "type": "workspace", "name": "Research WS", "created_at": "2026-01-02T00:00:00Z", "archived_at": nil},
	}
	s.DefaultWorkspace = map[string]any{
		"id": "wrkspc_DEFAULT", "type": "workspace", "name": "default", "created_at": "2026-01-01T00:00:00Z", "archived_at": nil,
	}
	s.Users = []map[string]any{
		{"id": "user_EXAMPLE_1", "type": "user", "email": "one@example.com", "name": "User One", "role": "admin", "added_at": "2026-01-01T00:00:00Z"},
		{"id": "user_EXAMPLE_2", "type": "user", "email": "two@example.com", "name": "User Two", "role": "developer", "added_at": "2026-01-02T00:00:00Z"},
	}
	s.Invites = []map[string]any{
		{"id": "inv_EXAMPLE_1", "type": "invite", "email": "inv1@example.com", "role": "admin", "status": "pending", "invited_at": "2026-11-01T00:00:00Z", "expires_at": "2026-11-22T00:00:00Z", "accepted_at": nil},
		{"id": "inv_EXAMPLE_2", "type": "invite", "email": "inv2@example.com", "role": "user", "status": "accepted", "invited_at": "2026-11-02T00:00:00Z", "expires_at": "2026-11-23T00:00:00Z", "accepted_at": "2026-11-03T00:00:00Z"},
	}
	s.OrgRateLimits = []map[string]any{
		{"id": "rl_ORG_1", "type": "rate_limit", "group_type": "tier", "models": []string{"claude-example"}, "limits": []map[string]any{{"type": "requests_per_minute", "value": 1000}}},
		{"id": "rl_ORG_2", "type": "rate_limit", "group_type": "tier", "models": []string{"claude-example-2"}, "limits": []map[string]any{{"type": "tokens_per_minute", "value": 50000}}},
	}
	s.WorkspaceRateLimits["wrkspc_EXAMPLE_1"] = []map[string]any{
		{"rate_limit_id": "rl_WS_1", "workspace_id": "wrkspc_EXAMPLE_1", "type": "workspace_rate_limit", "group_type": "tier", "models": []string{"claude-example"}, "limits": []map[string]any{{"type": "requests_per_minute", "value": 200, "org_limit": 1000, "source": map[string]any{"type": "workspace"}}}},
	}

	c := client(t, s.URL)
	meta := provider.TargetMeta{Target: "anthropic", Provider: "anthropic", OrgID: "org_EXAMPLE"}
	containers, err := c.ListContainers(context.Background(), meta)
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(containers) != 3 || containers[0].IsDefault || containers[1].IsDefault || !containers[2].IsDefault || containers[0].Name != "ProdWS" {
		t.Fatalf("containers: %+v", containers)
	}
	principals, err := c.ListPrincipals(context.Background(), meta)
	if err != nil || len(principals) != 2 || principals[0].Type != "user" || principals[0].Status != "active" {
		t.Fatalf("principals: %+v, err=%v", principals, err)
	}
	invites, err := c.ListInvites(context.Background(), meta)
	if err != nil || len(invites) != 2 || invites[0].Status != "pending" || invites[1].AcceptedAt == nil {
		t.Fatalf("invites: %+v, err=%v", invites, err)
	}
	controls, err := c.ListSpendControls(context.Background(), meta, []string{"wrkspc_EXAMPLE_1"})
	if err != nil {
		t.Fatalf("ListSpendControls: %v", err)
	}
	if len(controls) != 3 || controls[0].ScopeLevel != "org" || controls[2].ScopeLevel != "container" || controls[2].RateLimits[0].Source != "workspace" {
		t.Fatalf("spend controls: %+v", controls)
	}
}

func TestRateLimitsRejectsRepeatingCursor(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"rl_1","type":"rate_limit","limits":[]}],"next_page":"same"}`))
	}))
	defer s.Close()
	if _, err := client(t, s.URL).OrgRateLimits(context.Background()); err == nil {
		t.Fatal("expected error for repeating next_page cursor")
	}
}
