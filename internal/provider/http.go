// Package provider holds what the provider clients share: a GET-only HTTP
// client with retries, timeouts and sanitized errors.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mdfranz/provaud/internal/sanitize"
	"github.com/mdfranz/provaud/internal/secrets"
)

// MaxWait caps the pause between retries, whatever the server asks.
const MaxWait = 30 * time.Second

const (
	maxAttempts  = 4
	maxBodyBytes = 16 << 20
)

// APIError is a non-2xx response.
type APIError struct {
	Provider string
	Status   int
	Path     string
	Message  string
	// AfterFirstPage reports a listing failure after it began.
	AfterFirstPage bool
}

func (e *APIError) Error() string {
	return fmt.Sprintf("%s: GET %s: %d %s", e.Provider, e.Path, e.Status, e.Message)
}

// Options configures a client. Zero values select production defaults.
type Options struct {
	BaseURL   string
	Transport http.RoundTripper
	Timeout   time.Duration // per attempt
	Sleep     func(context.Context, time.Duration) error
}

// ErrNotReadOnly means a request that could change the account was refused.
var ErrNotReadOnly = errors.New("provaud is read-only: only GET requests are sent")

// readOnly refuses every method but GET before it reaches the network. Some
// audit credentials can write, so the program has to hold that line itself.
type readOnly struct{ next http.RoundTripper }

// RoundTrip implements http.RoundTripper.
func (r readOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet {
		if req.Body != nil {
			_ = req.Body.Close() // a RoundTripper must close the body
		}
		return nil, ErrNotReadOnly
	}
	next := r.next
	if next == nil {
		next = http.DefaultTransport
	}
	return next.RoundTrip(req)
}

// Client issues authenticated GET requests. It has no way to write.
type Client struct {
	name   string
	base   string
	secret secrets.Secret
	auth   func(http.Header, secrets.Secret)
	http   *http.Client
	sleep  func(context.Context, time.Duration) error
}

// NewClient returns a client. name prefixes errors; auth sets the credential
// and any other headers the provider requires.
func NewClient(name, defaultBaseURL string, secret secrets.Secret, auth func(http.Header, secrets.Secret), o Options) *Client {
	if o.BaseURL == "" {
		o.BaseURL = defaultBaseURL
	}
	if o.Timeout == 0 {
		o.Timeout = 30 * time.Second
	}
	if o.Sleep == nil {
		o.Sleep = sleep
	}
	return &Client{
		name:   name,
		base:   strings.TrimRight(o.BaseURL, "/"),
		secret: secret,
		auth:   auth,
		sleep:  o.Sleep,
		http: &http.Client{
			Transport: readOnly{o.Transport},
			Timeout:   o.Timeout,
			// These APIs do not redirect; never carry the key elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Clean sanitizes a remote string.
func Clean(s string) string { return sanitize.Text(s, sanitize.MaxLen) }

type attemptKey struct{}

// WithAttempt returns a child context carrying the 1-based request attempt number.
func WithAttempt(ctx context.Context, attempt int) context.Context {
	return context.WithValue(ctx, attemptKey{}, attempt)
}

// Attempt returns the 1-based request attempt number from ctx, or 1 if unset.
func Attempt(ctx context.Context) int {
	if n, ok := ctx.Value(attemptKey{}).(int); ok && n > 0 {
		return n
	}
	return 1
}

// Get fetches path into out, retrying rate limits, server errors and
// transport failures.
func (c *Client) Get(ctx context.Context, path string, q url.Values, out any) error {
	var last error
	for attempt := range maxAttempts {
		retryAfter, retry, err := c.once(WithAttempt(ctx, attempt+1), path, q, out)
		if err == nil {
			return nil
		}
		last = err
		if !retry || ctx.Err() != nil || attempt == maxAttempts-1 {
			break
		}
		wait := max(retryAfter, time.Second<<attempt)
		if err := c.sleep(ctx, min(wait, MaxWait)); err != nil {
			return err
		}
	}
	return last
}

func (c *Client) once(ctx context.Context, path string, q url.Values, out any) (retryAfter time.Duration, retry bool, err error) {
	target := c.base + path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, false, fmt.Errorf("%s: %w", c.name, err)
	}
	c.auth(req.Header, c.secret)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "provaud")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, true, fmt.Errorf("%s: GET %s: %w", c.name, path, err)
	}
	defer func() { _ = resp.Body.Close() }() // read-only; nothing to do on failure
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return 0, true, fmt.Errorf("%s: GET %s: reading response: %w", c.name, path, err)
	}
	if len(body) > maxBodyBytes {
		return 0, false, fmt.Errorf("%s: GET %s: response too large", c.name, path)
	}
	if resp.StatusCode != http.StatusOK {
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			retryAfter = time.Duration(min(s, int(MaxWait/time.Second))) * time.Second
		}
		retry = resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return retryAfter, retry, &APIError{Provider: c.name, Status: resp.StatusCode, Path: path, Message: c.errorMessage(body, resp.StatusCode)}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return 0, false, fmt.Errorf("%s: GET %s: decoding response: %w", c.name, path, err)
	}
	return 0, false, nil
}

// errorMessage takes only the error message, never the raw body. Most
// endpoints send {"error":{"message":...}}; some (OpenAI's safety cases) send
// {"error":"..."}.
func (c *Client) errorMessage(body []byte, status int) string {
	var e struct {
		Error json.RawMessage `json:"error"`
	}
	var msg string
	if json.Unmarshal(body, &e) == nil && len(e.Error) > 0 {
		var obj struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(e.Error, &obj) == nil {
			msg = obj.Message
		} else {
			_ = json.Unmarshal(e.Error, &msg) // not a string either: msg stays empty
		}
	}
	if msg == "" {
		return http.StatusText(status)
	}
	return Clean(redactKey(msg, c.secret.Reveal()))
}

// redactKey removes the key from a provider message, including the masked
// copies some providers echo (OpenAI's 401 shows the first and last
// characters around asterisks). A word is dropped if it holds a run of
// asterisks or begins or ends like the key.
func redactKey(msg, key string) string {
	if key != "" {
		msg = strings.ReplaceAll(msg, key, "[redacted]")
	}
	const edge = 4
	words := strings.Fields(msg)
	for i, w := range words {
		bare := strings.TrimRight(w, ".,;:)\"'")
		leaky := strings.Contains(bare, "***")
		if len(key) >= 3*edge && len(bare) >= edge {
			leaky = leaky || strings.HasPrefix(bare, key[:edge]) ||
				strings.HasSuffix(bare, key[len(key)-edge:])
		}
		if leaky {
			words[i] = "[redacted]" + w[len(bare):]
		}
	}
	return strings.Join(words, " ")
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
