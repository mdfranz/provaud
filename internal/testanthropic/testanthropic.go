// Package testanthropic is a fake Anthropic Admin API for tests. All data is
// made up.
package testanthropic

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Key is the credential the fake accepts.
const Key = "sk-ant-admin01-EXAMPLE"

// Server is the fake. Set its fields before making requests.
type Server struct {
	APIKey     string
	OrgID      string
	Compliance string // state type
	// Keys are listed in order, PageSize at a time; each needs an "id".
	Keys     []map[string]any
	PageSize int
	// HasMore breaks has_more on every page: "omit" drops it, "null" nulls it.
	HasMore string
	// Usage and Cost are analytics rows, filtered by the requested range and
	// paged PageSize at a time. Refreshed is data_refreshed_at; "" sends null.
	Usage, Cost []map[string]any
	Refreshed   string
	// Workspaces, DefaultWorkspace, Users, Invites, OrgRateLimits, and
	// WorkspaceRateLimits back the organization directory and rate-limit endpoints.
	Workspaces          []map[string]any
	DefaultWorkspace    map[string]any
	Users               []map[string]any
	Invites             []map[string]any
	OrgRateLimits       []map[string]any
	WorkspaceRateLimits map[string][]map[string]any
	// Fail maps a path to the statuses answered, in order, before succeeding.
	Fail map[string][]int

	URL string

	mu       sync.Mutex
	requests []string
}

// New starts a server that is closed when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{
		Refreshed: "2026-12-01T00:00:00Z", OrgID: "org_EXAMPLE", Compliance: "enabled", PageSize: 100,
		Users: []map[string]any{
			{"id": "user_EXAMPLE", "type": "user", "email": "user@example.com", "name": "Example User", "role": "developer", "added_at": "2026-01-01T00:00:00Z"},
		},
		Workspaces: []map[string]any{
			{"id": "wrkspc_EXAMPLE", "type": "workspace", "name": "Example Workspace", "created_at": "2026-01-01T00:00:00Z", "archived_at": nil},
		},
		DefaultWorkspace:    map[string]any{"id": "wrkspc_DEFAULT", "type": "workspace", "name": "default", "created_at": "2026-01-01T00:00:00Z", "archived_at": nil},
		WorkspaceRateLimits: map[string][]map[string]any{},
		Fail:                map[string][]int{},
	}
	hs := httptest.NewServer(s)
	t.Cleanup(hs.Close)
	s.URL = hs.URL
	return s
}

// Requests returns "METHOD path?query" for every request received.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func (s *Server) expectedKey() string {
	if s.APIKey != "" {
		return s.APIKey
	}
	return Key
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI())

	want := s.expectedKey()
	switch {
	case r.Method != http.MethodGet || r.Header.Get("x-api-key") != want || r.Header.Get("Authorization") != "":
		s.fail(w, http.StatusUnauthorized)
		return
	case r.Header.Get("anthropic-version") == "":
		s.fail(w, http.StatusBadRequest)
		return
	}
	if queue := s.Fail[r.URL.Path]; len(queue) > 0 {
		s.Fail[r.URL.Path] = queue[1:]
		s.fail(w, queue[0])
		return
	}
	switch r.URL.Path {
	case "/v1/organizations/me":
		reply(w, map[string]any{"type": "organization", "id": s.OrgID, "name": "Example Org"})
	case "/v1/organizations/compliance_settings":
		reply(w, map[string]any{"type": "compliance_settings", "state": map[string]any{"type": s.Compliance}})
	case "/v1/organizations/api_keys":
		s.replyAfterID(w, r, s.Keys, true)
	case "/v1/organizations/workspaces":
		ws := append([]map[string]any{}, s.Workspaces...)
		if r.URL.Query().Get("include_default") == "true" && s.DefaultWorkspace != nil {
			ws = append(ws, s.DefaultWorkspace)
		}
		s.replyAfterID(w, r, ws, false)
	case "/v1/organizations/users":
		s.replyAfterID(w, r, s.Users, false)
	case "/v1/organizations/invites":
		s.replyAfterID(w, r, s.Invites, false)
	case "/v1/organizations/rate_limits":
		s.replyNextPage(w, r, s.OrgRateLimits)
	case "/v1/organizations/analytics/usage":
		s.analytics(w, r, s.Usage)
	case "/v1/organizations/analytics/cost":
		s.analytics(w, r, s.Cost)
	default:
		if rest, ok := strings.CutPrefix(r.URL.Path, "/v1/organizations/workspaces/"); ok {
			if wsID, ok := strings.CutSuffix(rest, "/rate_limits"); ok && wsID != "" {
				s.replyNextPage(w, r, s.WorkspaceRateLimits[wsID])
				return
			}
		}
		s.fail(w, http.StatusNotFound)
	}
}

func (s *Server) replyAfterID(w http.ResponseWriter, r *http.Request, items []map[string]any, applyHasMore bool) {
	start := 0
	if after := r.URL.Query().Get("after_id"); after != "" {
		for i, item := range items {
			if item["id"] == after {
				start = i + 1
			}
		}
	}
	end := min(start+s.PageSize, len(items))
	page := append([]map[string]any{}, items[start:end]...)
	var last any
	if len(page) > 0 {
		last = page[len(page)-1]["id"]
	}
	body := map[string]any{"data": page, "has_more": end < len(items), "last_id": last}
	if applyHasMore {
		switch s.HasMore {
		case "":
		case "omit":
			delete(body, "has_more")
		case "null":
			body["has_more"] = nil
		}
	}
	reply(w, body)
}

func (s *Server) replyNextPage(w http.ResponseWriter, r *http.Request, items []map[string]any) {
	from, _ := strconv.Atoi(r.URL.Query().Get("page"))
	from = min(from, len(items))
	to := min(from+s.PageSize, len(items))
	var next any
	if to < len(items) {
		next = strconv.Itoa(to)
	}
	reply(w, map[string]any{"data": append([]map[string]any{}, items[from:to]...), "next_page": next})
}

// Row is one day of usage (requests) or cost (cents, as a string) for a key.
// An empty keyID means requests made without an API key.
func Row(day, keyID, metric string, value any) map[string]any {
	start, err := time.Parse(time.DateOnly, day)
	if err != nil {
		panic(err)
	}
	var id any
	if keyID != "" {
		id = keyID
	}
	data := map[string]any{"requests": value}
	if metric == "cost" {
		data = map[string]any{"amount": value, "currency": "USD"}
	}
	return map[string]any{
		"starting_at": start.Format(time.RFC3339), "ending_at": start.AddDate(0, 0, 1).Format(time.RFC3339),
		"group": map[string]any{"api_key_id": id}, metric: data,
	}
}

var earliestUsage = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func (s *Server) analytics(w http.ResponseWriter, r *http.Request, rows []map[string]any) {
	q := r.URL.Query()
	start, err1 := time.Parse(time.RFC3339, q.Get("starting_at"))
	end, err2 := time.Parse(time.RFC3339, q.Get("ending_at"))
	if err1 != nil || err2 != nil || start.Before(earliestUsage) || !start.Before(end) || end.Sub(start) > 31*24*time.Hour ||
		q.Get("group_by[]") != "api_key_id" || q.Get("time_bucket_width") != "1d" ||
		r.Header.Get("anthropic-beta") == "" {
		s.fail(w, http.StatusBadRequest)
		return
	}
	in := []map[string]any{}
	for _, row := range rows {
		at, err := time.Parse(time.RFC3339, row["starting_at"].(string))
		if err == nil && !at.Before(start) && at.Before(end) {
			in = append(in, row)
		}
	}
	from, _ := strconv.Atoi(q.Get("page")) // no page means the first
	to := min(from+s.PageSize, len(in))
	body := map[string]any{"data": in[min(from, to):to], "has_more": to < len(in), "next_page": nil, "data_refreshed_at": nil}
	if to < len(in) {
		body["next_page"] = strconv.Itoa(to)
	}
	if s.Refreshed != "" {
		body["data_refreshed_at"] = s.Refreshed
	}
	reply(w, body)
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // a failed write surfaces in the client
}

func (s *Server) fail(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	reply(w, map[string]any{"type": "error", "error": map[string]any{"type": "error", "message": "example failure for " + s.expectedKey()}})
}
