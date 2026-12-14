package store

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdfranz/provaud/internal/provider"
	"github.com/mdfranz/provaud/internal/secrets"
)

func openTestStore(t *testing.T) (*SQLiteStore, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "provaud.db")
	st, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.StartRun(context.Background(), Run{
		RunID:     "run_EXAMPLE",
		StartedAt: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC),
		Version:   "dev",
		Outcome:   "running",
	}); err != nil {
		t.Fatal(err)
	}
	return st, dbPath
}

func TestRecorderRetriesAndResponseBytes(t *testing.T) {
	st, _ := openTestStore(t)
	defer func() { _ = st.Close() }()

	var calls atomic.Int32
	bodies := []string{
		`{"error":{"message":"rate limited"}}`,
		`{"error":{"message":"server error"}}`,
		`{"ok":true,"items":["a","b"]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		switch n {
		case 1:
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusOK)
		}
		_, _ = io.WriteString(w, bodies[n-1])
	}))
	defer srv.Close()

	parsedURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	rec := &RecordingTransport{
		Store:    st,
		Log:      slog.New(slog.DiscardHandler),
		RunID:    "run_EXAMPLE",
		Target:   "example-target",
		Provider: "example-provider",
		Now:      func() time.Time { return time.Date(2026, 12, 13, 1, 2, 3, 0, time.UTC) },
	}
	client := provider.NewClient("example", srv.URL, secrets.New("sk-EXAMPLE"), func(h http.Header, s secrets.Secret) {
		h.Set("Authorization", "Bearer "+s.Reveal())
	}, provider.Options{
		Transport: rec,
		Sleep:     func(context.Context, time.Duration) error { return nil },
	})

	var out map[string]any
	q := url.Values{"a": {"1"}, "b": {"two"}}
	if err := client.Get(context.Background(), "/v1/example", q, &out); err != nil {
		t.Fatalf("Get: %v", err)
	}

	got, err := st.Requests(context.Background(), "run_EXAMPLE")
	if err != nil {
		t.Fatalf("Requests: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d request rows, want 3: %+v", len(got), got)
	}

	wantStatuses := []int{429, 500, 200}
	wantErrs := []string{"http_429", "http_500", ""}
	for i, r := range got {
		if r.Attempt != i+1 {
			t.Errorf("row %d attempt = %d, want %d", i, r.Attempt, i+1)
		}
		if r.StatusCode != wantStatuses[i] {
			t.Errorf("row %d status = %d, want %d", i, r.StatusCode, wantStatuses[i])
		}
		if r.ErrorCode != wantErrs[i] {
			t.Errorf("row %d error_code = %q, want %q", i, r.ErrorCode, wantErrs[i])
		}
		if r.ResponseBytes != int64(len(bodies[i])) {
			t.Errorf("row %d response_bytes = %d, want %d", i, r.ResponseBytes, len(bodies[i]))
		}
		if r.Method != http.MethodGet || r.Host != parsedURL.Host || r.Path != "/v1/example" || r.Params != "a=1&b=two" {
			t.Errorf("row %d request metadata = %+v", i, r)
		}
		if r.DurationMS < 0 {
			t.Errorf("row %d negative duration %d", i, r.DurationMS)
		}
	}
}

func TestRecorderTransportErrors(t *testing.T) {
	st, _ := openTestStore(t)
	defer func() { _ = st.Close() }()

	rec := &RecordingTransport{
		Store:    st,
		Log:      slog.New(slog.DiscardHandler),
		RunID:    "run_EXAMPLE",
		Target:   "example-target",
		Provider: "example-provider",
	}

	// 1. Timeout via slow server + short request context deadline.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(200 * time.Millisecond):
		}
	}))
	defer slow.Close()

	tCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(tCtx, http.MethodGet, slow.URL+"/slow", nil)
	if _, err := rec.RoundTrip(req); err == nil {
		t.Fatal("expected timeout error")
	}

	// 2. Explicit cancellation before sending.
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	req, _ = http.NewRequestWithContext(cCtx, http.MethodGet, slow.URL+"/canceled", nil)
	if _, err := rec.RoundTrip(req); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled error, got %v", err)
	}

	// 3. Connection refused against closed listener.
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, closedURL+"/refused", nil)
	if _, err := rec.RoundTrip(req); err == nil {
		t.Fatal("expected connection error")
	}

	rows, err := st.Requests(context.Background(), "run_EXAMPLE")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	wantCodes := []string{"timeout", "canceled", "connection_error"}
	for i, want := range wantCodes {
		if rows[i].StatusCode != 0 || rows[i].ErrorCode != want {
			t.Errorf("row %d: got (status=%d, error_code=%q), want (0, %q)", i, rows[i].StatusCode, rows[i].ErrorCode, want)
		}
	}
}

func TestRecorderNeverStoresHeadersCredentialsOrBodies(t *testing.T) {
	st, dbPath := openTestStore(t)

	const (
		sentinelKey        = "sk-ant-admin01-EXAMPLE-SECRET-TOKEN"
		sentinelRespHeader = "X-Sentinel-Resp-Header-Value"
		sentinelBodyMarker = "SECRET_RESPONSE_BODY_MARKER_XYZ"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom-Secret", sentinelRespHeader)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"marker":"`+sentinelBodyMarker+`"}`)
	}))
	defer srv.Close()

	rec := &RecordingTransport{
		Store:    st,
		RunID:    "run_EXAMPLE",
		Target:   "example-target",
		Provider: "example-provider",
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/keys?limit=10", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+sentinelKey)
	req.Header.Set("x-api-key", sentinelKey)

	resp, err := rec.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if err := st.FinishRun(context.Background(), "run_EXAMPLE", time.Now().UTC(), "ok"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(dbPath + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{sentinelKey, "Bearer", "Authorization", "x-api-key", sentinelRespHeader, sentinelBodyMarker} {
			if bytes.Contains(raw, []byte(forbidden)) {
				t.Errorf("database file %s contains forbidden string %q", dbPath+suffix, forbidden)
			}
		}
	}
}

func TestRecorderSetOrgIDAndBackfill(t *testing.T) {
	st, _ := openTestStore(t)
	defer func() { _ = st.Close() }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	rec := &RecordingTransport{
		Store:    st,
		RunID:    "run_EXAMPLE",
		Target:   "example-target",
		Provider: "anthropic",
	}
	req1, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/me", nil)
	resp1, err := rec.RoundTrip(req1)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp1.Body.Close()

	rec.SetOrgID("org_EXAMPLE")
	if err := st.SetTargetOrgID(context.Background(), "run_EXAMPLE", "example-target", "org_EXAMPLE"); err != nil {
		t.Fatal(err)
	}

	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/api_keys", nil)
	resp2, err := rec.RoundTrip(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()

	rows, err := st.Requests(context.Background(), "run_EXAMPLE")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	for i, r := range rows {
		if r.OrgID != "org_EXAMPLE" {
			t.Errorf("row %d org_id = %q, want org_EXAMPLE", i, r.OrgID)
		}
	}
}
