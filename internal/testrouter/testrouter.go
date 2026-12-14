// Package testrouter is a fake OpenRouter management API for tests. All data is
// made up.
package testrouter

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Key is the credential the fake accepts.
const Key = "sk-EXAMPLE-management"

// Failure is a canned error response.
type Failure struct {
	Status     int
	Message    string
	RetryAfter string
	Body       string // raw body; overrides Message
}

// Member is a workspace member of the fake.
type Member struct{ UserID, Role string }

// OrgMember is an organization member of the fake.
type OrgMember struct{ ID, Email, FirstName, LastName string }

// Server is the fake. Set its fields before making requests.
type Server struct {
	// Workspaces lists workspace IDs; Keys maps a workspace ID to key names.
	// The "" entry answers requests without workspace_id.
	Workspaces []string
	Keys       map[string][]string
	PageSize   int
	// Fields overrides the listed fields of the key with that name.
	Fields map[string]map[string]any
	// Members and Budgets are per workspace ID: its members, and how many
	// budgets it has. Workspaces not listed have none.
	Members map[string][]Member
	Budgets map[string]int
	// OrgMembers is served at /organization/members; set it to nil to answer 403, as for a
	// workspace-scoped key.
	OrgMembers []OrgMember
	// NoKeyWorkspaceID leaves workspace_id off listed keys.
	NoKeyWorkspaceID bool
	// Settings overrides fields of a workspace's settings.
	Settings map[string]map[string]any
	// Forbidden lists paths that answer 403, as for a key of the wrong scope.
	Forbidden map[string]bool
	// WorkspaceScoped makes /workspaces answer 403.
	WorkspaceScoped bool
	// Failures are consumed in order, per path, before normal responses.
	Failures map[string][]Failure

	URL string

	mu       sync.Mutex
	requests []string
}

// New starts a server that is closed when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{PageSize: 100, Keys: map[string][]string{}, Failures: map[string][]Failure{}, Members: map[string][]Member{}, Budgets: map[string]int{}, OrgMembers: []OrgMember{}}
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

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI())

	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+Key {
		fail(w, Failure{Status: http.StatusUnauthorized, Message: "bad method or key"})
		return
	}
	if queue := s.Failures[r.URL.Path]; len(queue) > 0 {
		s.Failures[r.URL.Path] = queue[1:]
		fail(w, queue[0])
		return
	}
	if s.Forbidden[r.URL.Path] {
		fail(w, Failure{Status: http.StatusForbidden, Message: "requires an organization-scoped management key"})
		return
	}
	q := r.URL.Query()
	if id, rest, ok := workspacePath(r.URL.Path); ok {
		s.workspace(w, id, rest, q.Get("offset"))
		return
	}
	switch r.URL.Path {
	case "/organization/members":
		if s.OrgMembers == nil {
			fail(w, Failure{Status: http.StatusForbidden, Message: "requires an organization-scoped management key"})
			return
		}
		data := []map[string]any{}
		for _, m := range pageOf(s.OrgMembers, q.Get("offset"), s.PageSize) {
			data = append(data, map[string]any{
				"id": m.ID, "email": m.Email, "first_name": m.FirstName, "last_name": m.LastName,
				"role": "org:member", "external_id": nil,
			})
		}
		reply(w, map[string]any{"data": data, "total_count": len(s.OrgMembers)})
	case "/workspaces":
		if s.WorkspaceScoped {
			fail(w, Failure{Status: http.StatusForbidden, Message: "requires an organization-scoped management key"})
			return
		}
		var data []map[string]any
		for _, id := range s.page(s.Workspaces, q.Get("offset")) {
			data = append(data, map[string]any{"id": id, "name": "name of " + id, "slug": id, "created_at": "2026-01-02T03:04:05Z"})
		}
		reply(w, map[string]any{"data": orEmpty(data), "total_count": len(s.Workspaces)})
	case "/keys":
		ws := q.Get("workspace_id")
		var data []map[string]any
		for _, name := range s.page(s.Keys[ws], q.Get("offset")) {
			id := ws
			if id == "" {
				id = "ws-default"
			}
			key := map[string]any{
				"hash": fmt.Sprintf("hash-%s-%s", id, name), "name": name, "workspace_id": id,
				"created_at": "2026-01-02T03:04:05.123456+00:00", "limit": nil, "expires_at": nil,
				"tags": []map[string]any{{"key": "team", "value": nil}},
			}
			if s.NoKeyWorkspaceID {
				delete(key, "workspace_id")
			}
			maps.Copy(key, s.Fields[name])
			data = append(data, key)
		}
		reply(w, map[string]any{"data": orEmpty(data)})
	default:
		fail(w, Failure{Status: http.StatusNotFound, Message: "not found"})
	}
}

// workspacePath splits /workspaces/{id}[/rest].
func workspacePath(path string) (id, rest string, ok bool) {
	p, found := strings.CutPrefix(path, "/workspaces/")
	if !found || p == "" {
		return "", "", false
	}
	id, rest, _ = strings.Cut(p, "/")
	return id, rest, true
}

// workspace answers the per-workspace endpoints. The id "default" names the
// workspace a key without workspace_id reaches.
func (s *Server) workspace(w http.ResponseWriter, id, rest, offset string) {
	if id == "default" {
		id = "ws-default"
	}
	switch rest {
	case "":
		d := map[string]any{
			"id": id, "name": "name of " + id, "created_at": "2026-01-02T03:04:05Z",
			"default_guardrail_id": nil, "include_byok_in_budgets": false,
			"is_observability_io_logging_enabled": false, "is_observability_broadcast_enabled": false,
			"is_data_discount_logging_enabled": false, "disabled_server_tools": []string{},
		}
		maps.Copy(d, s.Settings[id])
		reply(w, map[string]any{"data": d})
	case "members":
		data := []map[string]any{}
		for i, m := range pageOf(s.Members[id], offset, s.PageSize) {
			data = append(data, map[string]any{
				"id": fmt.Sprintf("member-%s-%d", offset, i), "user_id": m.UserID, "role": m.Role,
				"workspace_id": id, "created_at": "2026-01-03T00:00:00Z",
			})
		}
		reply(w, map[string]any{"data": data, "total_count": len(s.Members[id])})
	case "budgets":
		data := make([]map[string]any, s.Budgets[id])
		for i := range data {
			data[i] = map[string]any{"id": fmt.Sprintf("budget-%d", i)}
		}
		reply(w, map[string]any{"data": data, "include_byok_in_budgets": false})
	default:
		fail(w, Failure{Status: http.StatusNotFound, Message: "not found"})
	}
}

func (s *Server) page(all []string, offset string) []string {
	return pageOf(all, offset, s.PageSize)
}

func pageOf[T any](all []T, offset string, size int) []T {
	n, _ := strconv.Atoi(offset) // a missing offset means zero
	n = min(n, len(all))
	return all[n:min(n+size, len(all))]
}

func orEmpty(d []map[string]any) []map[string]any {
	if d == nil {
		return []map[string]any{}
	}
	return d
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // a failed write surfaces in the client
}

func fail(w http.ResponseWriter, f Failure) {
	if f.RetryAfter != "" {
		w.Header().Set("Retry-After", f.RetryAfter)
	}
	w.WriteHeader(f.Status)
	if f.Body != "" {
		_, _ = w.Write([]byte(f.Body))
		return
	}
	reply(w, map[string]any{"error": map[string]any{"code": f.Status, "message": f.Message}})
}
