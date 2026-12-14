package openai

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/secrets"
	"github.com/mdfranz/provaud/internal/testopenai"
)

func client(t *testing.T, url string) *Client {
	t.Helper()
	c, err := New(secrets.New(testopenai.Key), Options{BaseURL: url, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewRejectsOtherKeys(t *testing.T) {
	for _, key := range []string{"", "sk-proj-EXAMPLE", "sk-EXAMPLE", "sk-ant-admin01-EXAMPLE"} {
		_, err := New(secrets.New(key), Options{})
		if err == nil || (key != "" && strings.Contains(err.Error(), key)) {
			t.Errorf("%q: error = %v", key, err)
		}
	}
}

func TestListFollowsPages(t *testing.T) {
	s := testopenai.New(t)
	s.PageSize = 1
	s.Projects = []map[string]any{{"id": "proj_EXAMPLE_1"}, {"id": "proj_EXAMPLE_2"}, {"id": "proj_EXAMPLE_3"}}
	s.Fail["/v1/organization/projects"] = []int{http.StatusTooManyRequests}
	got, err := client(t, s.URL).Projects(context.Background())
	if err != nil || len(got) != 3 {
		t.Fatalf("projects %v, error %v", got, err)
	}
}

func TestListRejectsPartialResults(t *testing.T) {
	for _, broken := range []string{"has_more", "cursor"} {
		s := testopenai.New(t)
		s.Projects, s.Broken = []map[string]any{{"id": "proj_EXAMPLE"}}, broken
		if got, err := client(t, s.URL).Projects(context.Background()); err == nil {
			t.Errorf("%s: accepted %d projects", broken, len(got))
		}
	}
	s := testopenai.New(t)
	s.AdminKeys = []map[string]any{{"id": "key_EXAMPLE"}, {"id": "key_EXAMPLE"}}
	if _, err := client(t, s.URL).AdminKeys(context.Background()); err == nil {
		t.Error("a repeated key was accepted")
	}
}

func TestErrorRedactsKey(t *testing.T) {
	s := testopenai.New(t)
	s.Fail["/v1/organization"] = []int{http.StatusForbidden}
	_, err := client(t, s.URL).Organization(context.Background())
	var apiErr *provider.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || strings.Contains(err.Error(), testopenai.Key) {
		t.Errorf("error = %v", err)
	}
}
