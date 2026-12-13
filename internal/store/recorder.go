package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mdfranz/provaud/internal/provider"
)

// RecordingTransport is a shared http.RoundTripper that records every outbound
// provider HTTP attempt (including retries) in StateStore without ever storing
// headers, credentials, or response bodies.
type RecordingTransport struct {
	Base     http.RoundTripper
	Store    StateStore
	Log      *slog.Logger
	RunID    string
	Target   string
	Provider string
	Now      func() time.Time

	mu    sync.RWMutex
	orgID string
}

// SetOrgID updates the org_id attached to subsequent recorded attempts.
func (t *RecordingTransport) SetOrgID(id string) {
	t.mu.Lock()
	t.orgID = id
	t.mu.Unlock()
}

// OrgID returns the currently bound org_id.
func (t *RecordingTransport) OrgID() string {
	t.mu.RLock()
	id := t.orgID
	t.mu.RUnlock()
	return id
}

// RoundTrip implements http.RoundTripper.
func (t *RecordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	startedAt := now().UTC()
	mono := time.Now()

	resp, err := base.RoundTrip(req)

	rec := RequestRecord{
		RunID:     t.RunID,
		Target:    t.Target,
		Provider:  t.Provider,
		OrgID:     t.OrgID(),
		StartedAt: startedAt,
		Method:    req.Method,
		Host:      req.URL.Host,
		Path:      req.URL.Path,
		Params:    req.URL.RawQuery,
		Attempt:   provider.Attempt(req.Context()),
	}

	if err != nil {
		rec.DurationMS = time.Since(mono).Milliseconds()
		rec.ErrorCode = classifyError(err)
		t.record(req.Context(), rec)
		return nil, err
	}

	rec.StatusCode = resp.StatusCode
	if resp.StatusCode >= 400 {
		rec.ErrorCode = fmt.Sprintf("http_%d", resp.StatusCode)
	}
	if resp.Body == nil || resp.Body == http.NoBody {
		rec.DurationMS = time.Since(mono).Milliseconds()
		t.record(req.Context(), rec)
		return resp, nil
	}

	resp.Body = &countingBody{
		rc:  resp.Body,
		ctx: req.Context(),
		onClose: func(n int64, readErr bool) {
			rec.DurationMS = time.Since(mono).Milliseconds()
			rec.ResponseBytes = n
			if readErr && rec.ErrorCode == "" {
				rec.ErrorCode = "read_error"
			}
			t.record(req.Context(), rec)
		},
	}
	return resp, nil
}

func (t *RecordingTransport) record(ctx context.Context, rec RequestRecord) {
	if t.Store == nil {
		return
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := t.Store.RecordRequest(rctx, rec); err != nil && t.Log != nil {
		t.Log.Warn("record provider request failed", "error", err.Error())
	}
}

type countingBody struct {
	rc      io.ReadCloser
	ctx     context.Context
	bytes   atomic.Int64
	readErr atomic.Bool
	once    sync.Once
	onClose func(bytes int64, readErr bool)
}

func (b *countingBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		b.bytes.Add(int64(n))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		b.readErr.Store(true)
	}
	return n, err
}

func (b *countingBody) Close() error {
	err := b.rc.Close()
	b.once.Do(func() {
		b.onClose(b.bytes.Load(), b.readErr.Load())
	})
	return err
}

func classifyError(err error) string {
	switch {
	case errors.Is(err, provider.ErrNotReadOnly):
		return "not_read_only"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns_error"
	}
	var (
		tlsHeaderErr tls.RecordHeaderError
		tlsCertErr   *tls.CertificateVerificationError
		x509Invalid  x509.CertificateInvalidError
		x509Unknown  x509.UnknownAuthorityError
		x509Host     x509.HostnameError
	)
	if errors.As(err, &tlsHeaderErr) || errors.As(err, &tlsCertErr) ||
		errors.As(err, &x509Invalid) || errors.As(err, &x509Unknown) || errors.As(err, &x509Host) {
		return "tls_error"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "connection_error"
	}
	return "transport_error"
}
