package provider

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mdfranz/provaud/internal/secrets"
)

func TestOnlyGETLeavesTheClient(t *testing.T) {
	var reached atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer s.Close()
	c := NewClient("example", s.URL, secrets.New("EXAMPLE"), func(http.Header, secrets.Secret) {}, Options{})

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead} {
		req, err := http.NewRequestWithContext(context.Background(), method, s.URL, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.http.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrNotReadOnly) {
			t.Errorf("%s: error = %v", method, err)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("%d writing requests reached the server", n)
	}
}

// A provider that built its own requests or HTTP client would skip the guard.
func TestProvidersUseTheSharedClient(t *testing.T) {
	bypass := regexp.MustCompile(`(^|[^.\w])http\.(Client\b|DefaultClient|NewRequest|Get\(|Head\(|Post)`)
	files, err := filepath.Glob("*/*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no provider sources found: %v", err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if found := bypass.Find(source); found != nil {
			t.Errorf("%s uses %s: send requests through provider.Client", file, found)
		}
	}
}
