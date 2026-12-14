package openrouter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/secrets"
	"github.com/mdfranz/provaud/internal/testrouter"
)

func client(url string, waits *[]time.Duration) *Client {
	return New(secrets.New(testrouter.Key), Options{BaseURL: url, Sleep: func(_ context.Context, d time.Duration) error {
		if waits != nil {
			*waits = append(*waits, d)
		}
		return nil
	}})
}

func TestKeysPaginates(t *testing.T) {
	s := testrouter.New(t)
	s.PageSize = 2
	s.Keys["ws-a"] = []string{"k1", "k2", "k3", "k4", "k5"}
	keys, err := client(s.URL, nil).Keys(context.Background(), "ws-a")
	if err != nil || len(keys) != 5 {
		t.Fatalf("got %d keys, %v", len(keys), err)
	}
	reqs := s.Requests()
	// Four overlapping pages, the overlap alone, then the empty confirmation.
	if len(reqs) != 6 || !strings.Contains(reqs[1], "offset=1") {
		t.Fatalf("requests: %v", reqs)
	}
	for _, want := range []string{"include_disabled=true", "include_expired=true", "workspace_id=ws-a"} {
		if !strings.Contains(reqs[0], want) {
			t.Errorf("request %q lacks %q", reqs[0], want)
		}
	}
	if keys[0].Limit != nil || keys[0].ExpiresAt != nil || keys[0].CreatedAt.IsZero() || keys[0].Tags[0].Value != nil {
		t.Errorf("decoded key: %+v", keys[0])
	}
}

func TestWorkspacesPaginates(t *testing.T) {
	s := testrouter.New(t)
	s.PageSize = 2
	s.Workspaces = []string{"ws-a", "ws-b", "ws-c"}
	ws, err := client(s.URL, nil).Workspaces(context.Background())
	if err != nil || len(ws) != 3 {
		t.Fatalf("got %v, %v", ws, err)
	}
}

// A workspace deleted between pages shifts another behind the next offset.
func TestWorkspaceCountChange(t *testing.T) {
	s := testrouter.New(t)
	s.Failures["/workspaces"] = []testrouter.Failure{
		{Status: 200, Body: `{"data":[{"id":"ws-a"},{"id":"ws-b"}],"total_count":3}`},
		{Status: 200, Body: `{"data":[],"total_count":2}`},
	}
	ws, err := client(s.URL, nil).Workspaces(context.Background())
	if ws != nil || err == nil || !strings.Contains(err.Error(), "count changed") {
		t.Fatalf("got %v, %v", ws, err)
	}
}

// Keys have no total, so a change between pages shows only in the overlap.
func TestKeysChangedDuringListing(t *testing.T) {
	for name, after := range map[string][]string{
		"deleted before the offset": {"k2", "k3", "k4", "k5"},
		"deleted the overlap item":  {"k1", "k3", "k4", "k5"},
		"inserted at the front":     {"k0", "k1", "k2", "k3", "k4", "k5"},
		"shrunk below the offset":   {},
	} {
		t.Run(name, func(t *testing.T) {
			s := testrouter.New(t)
			s.PageSize = 2
			s.Keys[""] = []string{"k1", "k2", "k3", "k4", "k5"}
			calls := 0
			hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls++; calls == 2 {
					s.Keys[""] = after // no request is in flight on s
				}
				s.ServeHTTP(w, r)
			}))
			defer hs.Close()
			keys, err := client(hs.URL, nil).Keys(context.Background(), "")
			if keys != nil || !errors.Is(err, errShifted) {
				t.Fatalf("got %v, %v", keys, err)
			}
		})
	}
}

func TestRetry(t *testing.T) {
	s := testrouter.New(t)
	s.Failures["/keys"] = []testrouter.Failure{
		{Status: http.StatusTooManyRequests, RetryAfter: "7"},
		{Status: http.StatusBadGateway, Body: "<html>"},
		{Status: http.StatusTooManyRequests, RetryAfter: "99999"},
	}
	var waits []time.Duration
	if _, err := client(s.URL, &waits).Keys(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{7 * time.Second, 2 * time.Second, provider.MaxWait}
	if len(waits) != 3 || waits[0] != want[0] || waits[1] != want[1] || waits[2] != want[2] {
		t.Errorf("waits = %v, want %v", waits, want)
	}
}

func TestErrors(t *testing.T) {
	limited := testrouter.Failure{Status: http.StatusTooManyRequests}
	for name, tc := range map[string]struct {
		failures []testrouter.Failure
		requests int
		want     string
	}{
		"client error is not retried": {[]testrouter.Failure{{Status: 401, Message: "nope"}}, 1, "401 nope"},
		"retries are bounded":         {[]testrouter.Failure{limited, limited, limited, limited}, 4, "429"},
		"message is sanitized":        {[]testrouter.Failure{{Status: 400, Message: "bad\x1b]0;x\a " + testrouter.Key}}, 1, "bad]0;x [redacted]"},
		"raw body is not echoed":      {[]testrouter.Failure{{Status: 400, Body: "secret page"}}, 1, "400 Bad Request"},
		"missing data is an error":    {[]testrouter.Failure{{Status: 200, Body: `{}`}}, 1, "no data field"},
		"bad JSON is an error":        {[]testrouter.Failure{{Status: 200, Body: `<html>`}}, 1, "decoding"},
		"item without hash":           {[]testrouter.Failure{{Status: 200, Body: `{"data":[{}]}`}}, 1, "no identifier"},
	} {
		t.Run(name, func(t *testing.T) {
			s := testrouter.New(t)
			s.Failures["/keys"] = tc.failures
			keys, err := client(s.URL, nil).Keys(context.Background(), "")
			if err == nil || keys != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, %v; want error containing %q", keys, err, tc.want)
			}
			if strings.Contains(err.Error(), testrouter.Key) || strings.Contains(err.Error(), "secret page") {
				t.Errorf("leak: %v", err)
			}
			if n := len(s.Requests()); n != tc.requests {
				t.Errorf("%d requests, want %d", n, tc.requests)
			}
		})
	}
}

func TestPartialFailureReturnsNothing(t *testing.T) {
	s := testrouter.New(t)
	s.PageSize = 2
	s.Keys[""] = []string{"k1", "k2", "k3"}
	// The first page succeeds, then the second fails.
	calls := 0
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls++; calls > 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		s.ServeHTTP(w, r)
	}))
	defer hs.Close()
	keys, err := client(hs.URL, nil).Keys(context.Background(), "")
	var apiErr *APIError
	if keys != nil || !errors.As(err, &apiErr) {
		t.Fatalf("got %v, %v", keys, err)
	}
}

func TestIgnoredOffsetAndShortTotal(t *testing.T) {
	body := `{"data":[{"hash":"h1","id":"ws-a"},{"hash":"h2","id":"ws-b"}],"total_count":5}`
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer hs.Close()
	if _, err := client(hs.URL, nil).Keys(context.Background(), ""); err == nil || !errors.Is(err, errShifted) {
		t.Errorf("ignored offset: %v", err)
	}
	s := testrouter.New(t)
	s.Failures["/workspaces"] = []testrouter.Failure{{Status: 200, Body: `{"data":[],"total_count":2}`}}
	if _, err := client(s.URL, nil).Workspaces(context.Background()); err == nil {
		t.Error("short workspace list accepted")
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	other := testrouter.New(t)
	hs := httptest.NewServer(http.RedirectHandler(other.URL+"/keys", http.StatusFound))
	defer hs.Close()
	if _, err := client(hs.URL, nil).Keys(context.Background(), ""); err == nil {
		t.Fatal("redirect accepted")
	}
	if n := len(other.Requests()); n != 0 {
		t.Fatalf("followed redirect: %d requests", n)
	}
}

func TestTimeoutAndCancel(t *testing.T) {
	release := make(chan struct{})
	hs := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hs.Close()
	defer close(release)
	c := New(secrets.New(testrouter.Key), Options{BaseURL: hs.URL, Timeout: 10 * time.Millisecond,
		Sleep: func(context.Context, time.Duration) error { return nil }})
	if _, err := c.Keys(context.Background(), ""); err == nil {
		t.Fatal("no timeout error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client(hs.URL, nil).Keys(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestWorkspaceMembers(t *testing.T) {
	s := testrouter.New(t)
	s.Members["ws-a"] = []testrouter.Member{{UserID: "user-a", Role: "admin"}}
	m, err := client(s.URL, nil).WorkspaceMembers(context.Background(), "ws-a")
	if err != nil || len(m) != 1 || m[0].UserID != "user-a" || m[0].Role != "admin" || m[0].CreatedAt == nil {
		t.Fatalf("got %+v, %v", m, err)
	}
}

// A list shorter than its own total_count must not be taken as complete.
func TestWorkspaceMembersTruncated(t *testing.T) {
	s := testrouter.New(t)
	s.Failures["/workspaces/ws-a/members"] = []testrouter.Failure{{Status: 200, Body: `{"data":[{"user_id":"user-a","role":"admin"}],"total_count":2}`}}
	if _, err := client(s.URL, nil).WorkspaceMembers(context.Background(), "ws-a"); err == nil {
		t.Fatalf("err = %v", err)
	}
}

func TestWorkspaceSettingsAndBudgets(t *testing.T) {
	s := testrouter.New(t)
	s.Budgets["ws-a"] = 2
	s.Settings = map[string]map[string]any{"ws-a": {"include_byok_in_budgets": true}}
	c := client(s.URL, nil)
	d, err := c.Workspace(context.Background(), "ws-a")
	if err != nil || d.ID != "ws-a" || !d.IncludeBYOKInBudgets || d.DefaultGuardrailID != nil {
		t.Fatalf("got %+v, %v", d, err)
	}
	b, err := c.WorkspaceBudgets(context.Background(), "ws-a")
	if err != nil || b != 2 {
		t.Fatalf("got %+v, %v", b, err)
	}
}

func TestMembersPaginate(t *testing.T) {
	s := testrouter.New(t)
	s.PageSize = 2
	for _, id := range []string{"u1", "u2", "u3", "u4", "u5"} {
		s.Members["ws-a"] = append(s.Members["ws-a"], testrouter.Member{UserID: id, Role: "member"})
		s.OrgMembers = append(s.OrgMembers, testrouter.OrgMember{ID: id, Email: id + "@example.com"})
	}
	c := client(s.URL, nil)
	ws, err := c.WorkspaceMembers(context.Background(), "ws-a")
	if err != nil || len(ws) != 5 {
		t.Fatalf("workspace: %d, %v", len(ws), err)
	}
	org, err := c.OrgMembers(context.Background())
	if err != nil || len(org) != 5 {
		t.Fatalf("organization: %d, %v", len(org), err)
	}
}

func TestMalformedWorkspaceResponses(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, path, body string
		call             func(*Client) error
	}{
		{"workspace without data", "/workspaces/ws-a", `{}`, func(c *Client) error { _, err := c.Workspace(ctx, "ws-a"); return err }},
		{"workspace without id", "/workspaces/ws-a", `{"data":{}}`, func(c *Client) error { _, err := c.Workspace(ctx, "ws-a"); return err }},
		{"budgets without data", "/workspaces/ws-a/budgets", `{}`, func(c *Client) error { _, err := c.WorkspaceBudgets(ctx, "ws-a"); return err }},
		{"members without count", "/workspaces/ws-a/members", `{"data":[]}`, func(c *Client) error { _, err := c.WorkspaceMembers(ctx, "ws-a"); return err }},
		{"member without user_id", "/workspaces/ws-a/members", `{"data":[{"role":"member"}],"total_count":1}`, func(c *Client) error { _, err := c.WorkspaceMembers(ctx, "ws-a"); return err }},
	} {
		s := testrouter.New(t)
		s.Failures[tc.path] = []testrouter.Failure{{Status: 200, Body: tc.body}}
		if err := tc.call(client(s.URL, nil)); err == nil {
			t.Errorf("%s: no error", tc.name)
		}
	}
}
