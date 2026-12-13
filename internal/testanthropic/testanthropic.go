// Package testanthropic is a fake Anthropic Admin API for tests. All data is
// made up.
package testanthropic

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// Key is the credential the fake accepts.
const Key = "sk-ant-admin01-EXAMPLE"

// Server is the fake. Set its fields before making requests.
type Server struct {
	OrgID      string
	Compliance string // state type
	// Keys are listed in order, PageSize at a time; each needs an "id".
	Keys     []map[string]any
	PageSize int
	// HasMore breaks has_more on every page: "omit" drops it, "null" nulls it.
	HasMore string
	// Fail maps a path to the statuses answered, in order, before succeeding.
	Fail map[string][]int

	URL string

	mu       sync.Mutex
	requests []string
}

// New starts a server that is closed when the test ends.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{OrgID: "org_EXAMPLE", Compliance: "enabled", PageSize: 100, Fail: map[string][]int{}}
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

	switch {
	case r.Method != http.MethodGet || r.Header.Get("x-api-key") != Key || r.Header.Get("Authorization") != "":
		fail(w, http.StatusUnauthorized)
		return
	case r.Header.Get("anthropic-version") == "":
		fail(w, http.StatusBadRequest)
		return
	}
	if queue := s.Fail[r.URL.Path]; len(queue) > 0 {
		s.Fail[r.URL.Path] = queue[1:]
		fail(w, queue[0])
		return
	}
	switch r.URL.Path {
	case "/v1/organizations/me":
		reply(w, map[string]any{"type": "organization", "id": s.OrgID, "name": "Example Org"})
	case "/v1/organizations/compliance_settings":
		reply(w, map[string]any{"type": "compliance_settings", "state": map[string]any{"type": s.Compliance}})
	case "/v1/organizations/api_keys":
		start := 0
		if after := r.URL.Query().Get("after_id"); after != "" {
			for i, k := range s.Keys {
				if k["id"] == after {
					start = i + 1
				}
			}
		}
		end := min(start+s.PageSize, len(s.Keys))
		page := append([]map[string]any{}, s.Keys[start:end]...)
		var last any
		if len(page) > 0 {
			last = page[len(page)-1]["id"]
		}
		body := map[string]any{"data": page, "has_more": end < len(s.Keys), "last_id": last}
		switch s.HasMore {
		case "":
		case "omit":
			delete(body, "has_more")
		case "null":
			body["has_more"] = nil
		}
		reply(w, body)
	default:
		fail(w, http.StatusNotFound)
	}
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // a failed write surfaces in the client
}

func fail(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	reply(w, map[string]any{"type": "error", "error": map[string]any{"type": "error", "message": "example failure for " + Key}})
}
