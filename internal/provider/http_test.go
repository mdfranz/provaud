package provider

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestAttemptContextAcrossRetries(t *testing.T) {
	if got := Attempt(context.Background()); got != 1 {
		t.Fatalf("default Attempt = %d, want 1", got)
	}
	if got := Attempt(WithAttempt(context.Background(), 0)); got != 1 {
		t.Fatalf("non-positive Attempt = %d, want 1", got)
	}

	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer s.Close()

	var attempts []int
	var calls atomic.Int32
	c := NewClient("example", s.URL, secrets.New("EXAMPLE"), func(http.Header, secrets.Secret) {}, Options{
		Sleep: func(context.Context, time.Duration) error { return nil },
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts = append(attempts, Attempt(req.Context()))
			if calls.Add(1) < 3 {
				return &http.Response{StatusCode: http.StatusTooManyRequests, Header: make(http.Header), Body: http.NoBody}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
		}),
	})
	var out any
	// Empty body triggers decode error on 200, which stops retries on attempt 3.
	_ = c.Get(context.Background(), "/keys", nil, &out)
	if !slices.Equal(attempts, []int{1, 2, 3}) {
		t.Errorf("attempts = %v, want [1 2 3]", attempts)
	}
}

func TestErrorRedactsMaskedKey(t *testing.T) {
	const key = "sk-EXAMPLE-0123456789-abcdefghij-wxyz"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"Incorrect API key provided: sk-EXAMP*************wxyz. You can find your API key elsewhere."}}`))
	}))
	defer s.Close()
	c := NewClient("example", s.URL, secrets.New(key), func(http.Header, secrets.Secret) {}, Options{})
	var out any
	err := c.Get(context.Background(), "/keys", nil, &out)
	if err == nil {
		t.Fatal("want an error")
	}
	for _, leak := range []string{"sk-EXAMP", "wxyz", "***"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error %q leaks %q", err, leak)
		}
	}
	if !strings.Contains(err.Error(), "Incorrect API key provided: [redacted]. You can find") {
		t.Errorf("error = %q", err)
	}
}

func TestRedactKeyKeepsOrdinaryWords(t *testing.T) {
	const key = "sk-EXAMPLE-0123456789-abcdefghij-wxyz"
	msg := "Missing scopes: api.safety.read. Check your role."
	if got := redactKey(msg, key); got != msg {
		t.Errorf("redactKey = %q", got)
	}
}
