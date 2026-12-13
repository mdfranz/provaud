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

// Server is the fake. Set its fields before making requests.
type Server struct {
	// Workspaces lists workspace IDs; Keys maps a workspace ID to key names.
	// The "" entry answers requests without workspace_id.
	Workspaces []string
	Keys       map[string][]string
	PageSize   int
	// Fields overrides the listed fields of the key with that name.
	Fields map[string]map[string]any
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
	s := &Server{PageSize: 100, Keys: map[string][]string{}, Failures: map[string][]Failure{}}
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
	q := r.URL.Query()
	switch r.URL.Path {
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
			maps.Copy(key, s.Fields[name])
			data = append(data, key)
		}
		reply(w, map[string]any{"data": orEmpty(data)})
	default:
		fail(w, Failure{Status: http.StatusNotFound, Message: "not found"})
	}
}

func (s *Server) page(all []string, offset string) []string {
	n, _ := strconv.Atoi(offset) // a missing offset means zero
	n = min(n, len(all))
	return all[n:min(n+s.PageSize, len(all))]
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
