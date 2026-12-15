// Package testopenai is a fake OpenAI Admin API for tests. All data is made up.
package testopenai

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Key is the Admin credential the fake accepts.
const Key = "sk-admin-EXAMPLE"

// SafetyKey is the restricted Safety: Read credential the fake accepts for
// safety case lookups.
const SafetyKey = "sk-svcacct-SAFETY-EXAMPLE"

// NoScopeKey is a valid restricted key without Safety: Read.
const NoScopeKey = "sk-svcacct-NOSCOPE-EXAMPLE"

// Server is the fake. Set its fields before making requests.
type Server struct {
	OrgID string
	// Lists are returned in order, PageSize at a time; each item needs an "id".
	Projects    []map[string]any
	ProjectKeys map[string][]map[string]any
	AdminKeys   []map[string]any
	Users       []map[string]any
	// ServiceAccounts maps a project ID to its service accounts.
	ServiceAccounts map[string][]map[string]any
	// Cases maps a safety case ID to the case this org owns.
	Cases    map[string]map[string]any
	PageSize int
	// Broken omits has_more ("has_more") or repeats one cursor ("cursor").
	Broken string
	// Fail maps a path to the statuses answered, in order, before succeeding.
	Fail map[string][]int

	URL string

	mu       sync.Mutex
	requests []string
}

// New starts a server that is closed when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{OrgID: "org-EXAMPLE", PageSize: 100, ProjectKeys: map[string][]map[string]any{}, ServiceAccounts: map[string][]map[string]any{}, Cases: map[string]map[string]any{}, Fail: map[string][]int{}}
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

	if caseID, ok := strings.CutPrefix(r.URL.Path, "/v1/safety/cases/"); ok && r.Method == http.MethodGet {
		s.safetyCase(w, r, caseID)
		return
	}
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+Key {
		fail(w, http.StatusUnauthorized)
		return
	}
	if queue := s.Fail[r.URL.Path]; len(queue) > 0 {
		s.Fail[r.URL.Path] = queue[1:]
		fail(w, queue[0])
		return
	}
	q := r.URL.Query()
	projectPath := strings.TrimPrefix(r.URL.Path, "/v1/organization/projects/")
	projectID, isKeys := strings.CutSuffix(projectPath, "/api_keys")
	accountsOf, isAccounts := strings.CutSuffix(projectPath, "/service_accounts")
	switch {
	case isAccounts && s.archived(accountsOf):
		archivedProject(w, accountsOf)
	case isAccounts:
		s.page(w, r, s.ServiceAccounts[accountsOf])
	case r.URL.Path == "/v1/organization/users":
		s.page(w, r, s.Users)
	case r.URL.Path == "/v1/organization":
		reply(w, map[string]any{"object": "organization", "id": s.OrgID, "name": "example-org"})
	case r.URL.Path == "/v1/organization/projects" && q.Get("include_archived") == "true":
		s.page(w, r, s.Projects)
	case r.URL.Path == "/v1/organization/admin_api_keys":
		s.page(w, r, s.AdminKeys)
	case isKeys && s.archived(projectID):
		// The real API refuses to list keys of an archived project.
		w.WriteHeader(http.StatusBadRequest)
		reply(w, map[string]any{"error": map[string]any{
			"message": "Project '" + projectID + "' is archived. You can only list API keys for an active project.",
		}})
	case isKeys && q.Get("status") == "all" && q.Get("owner_project_access") == "any":
		s.page(w, r, s.ProjectKeys[projectID])
	default:
		fail(w, http.StatusNotFound)
	}
}

// safetyCase answers as the real API does: an Admin key lacks the scope, and
// a case another org owns is indistinguishable from none.
func (s *Server) safetyCase(w http.ResponseWriter, r *http.Request, id string) {
	switch r.Header.Get("Authorization") {
	case "Bearer " + SafetyKey:
	case "Bearer " + Key, "Bearer " + NoScopeKey:
		w.WriteHeader(http.StatusForbidden)
		// This endpoint sends the error as a bare string.
		reply(w, map[string]any{"error": "You have insufficient permissions for this operation. Missing scopes: api.safety.read."})
		return
	default:
		fail(w, http.StatusUnauthorized)
		return
	}
	if queue := s.Fail[r.URL.Path]; len(queue) > 0 {
		s.Fail[r.URL.Path] = queue[1:]
		fail(w, queue[0])
		return
	}
	c, ok := s.Cases[id]
	if !ok {
		fail(w, http.StatusNotFound)
		return
	}
	reply(w, c)
}

func (s *Server) archived(projectID string) bool {
	for _, p := range s.Projects {
		if p["id"] == projectID {
			return p["status"] == "archived"
		}
	}
	return false
}

// archivedProject answers as the real API does for an archived project.
func archivedProject(w http.ResponseWriter, projectID string) {
	w.WriteHeader(http.StatusBadRequest)
	reply(w, map[string]any{"error": map[string]any{
		"message": "Project '" + projectID + "' is archived. You can only list API keys for an active project.",
	}})
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, items []map[string]any) {
	start := 0
	if after := r.URL.Query().Get("after"); after != "" {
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
	body := map[string]any{"object": "list", "data": page, "has_more": end < len(items), "last_id": last}
	switch s.Broken {
	case "has_more":
		delete(body, "has_more")
	case "cursor":
		body["has_more"], body["last_id"] = true, ""
	}
	reply(w, body)
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // a failed write surfaces in the client
}

func fail(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	reply(w, map[string]any{"error": map[string]any{"message": "example failure for " + Key}})
}
