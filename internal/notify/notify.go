// Package notify posts attestation expiry summaries to a generic webhook.
//
// It is the only network-writing code path in agent-catalog and only runs when
// the operator explicitly invokes `agent-catalog notify --webhook-url URL`
// (or, for local tests, an httptest URL). It never retries non-idempotent
// methods, never follows redirects, bounds retries/timeouts and never logs or
// embeds the bearer token.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-catalog/internal/catalog"
)

const (
	// PayloadSchema identifies the webhook payload document.
	PayloadSchema = "agent-catalog.expiry-notification/v1"
	// DefaultTimeout is the per-attempt HTTP timeout.
	DefaultTimeout = 10 * time.Second
	// DefaultAttempts is the total number of attempts (1 initial + 2 retries).
	DefaultAttempts = 3
	// DefaultBackoff is the delay before the first retry; it doubles per retry.
	DefaultBackoff = 500 * time.Millisecond
	// maxResponseBody bounds how much of a webhook response is read.
	maxResponseBody = 64 << 10
	// maxErrorBody is how much of a failed response body is quoted in errors.
	maxErrorBody = 256
)

// Payload is the JSON document POSTed to the webhook. It embeds the expiry
// report and an optional full stats summary; field order is deterministic.
type Payload struct {
	Schema         string                `json:"schema"`
	Tool           string                `json:"tool"`
	ToolVersion    string                `json:"tool_version,omitempty"`
	GeneratedAt    string                `json:"generated_at"`
	Today          string                `json:"today"`
	ExpiringBefore string                `json:"expiring_before,omitempty"`
	Status         string                `json:"status"` // ok | warning | expired
	ExpiredCount   int                   `json:"expired_count"`
	ExpiringCount  int                   `json:"expiring_count"`
	Expired        []catalog.ExpiryEntry `json:"expired"`
	Expiring       []catalog.ExpiryEntry `json:"expiring"`
	Stats          *catalog.Summary      `json:"stats,omitempty"`
	Summary        catalog.Summary       `json:"summary"`
}

// BuildPayload assembles the webhook payload from an expiry report and catalog
// summary.
func BuildPayload(version string, rep catalog.ExpiryReport, summary catalog.Summary, includeStats bool) Payload {
	p := Payload{
		Schema: PayloadSchema, Tool: "agent-catalog", ToolVersion: version,
		GeneratedAt: rep.GeneratedAt, Today: rep.Today, ExpiringBefore: rep.ExpiringBefore,
		ExpiredCount: rep.ExpiredCount, ExpiringCount: rep.ExpiringCount,
		Expired: rep.Expired, Expiring: rep.Expiring, Summary: summary,
	}
	if p.Expired == nil {
		p.Expired = []catalog.ExpiryEntry{}
	}
	if p.Expiring == nil {
		p.Expiring = []catalog.ExpiryEntry{}
	}
	switch {
	case rep.ExpiredCount > 0:
		p.Status = "expired"
	case rep.ExpiringCount > 0:
		p.Status = "warning"
	default:
		p.Status = "ok"
	}
	if includeStats {
		cp := summary
		p.Stats = &cp
	}
	return p
}

// Options configures a webhook delivery.
type Options struct {
	URL      string
	Token    string              // optional bearer token; never logged
	Timeout  time.Duration       // per attempt (default DefaultTimeout)
	Attempts int                 // total attempts (default DefaultAttempts)
	Backoff  time.Duration       // base retry delay (default DefaultBackoff)
	Client   *http.Client        // optional; defaults to a fresh client with no redirect following
	Sleep    func(time.Duration) // test seam; defaults to time.Sleep
}

// Result describes a completed (or failed) delivery.
type Result struct {
	Attempts   int
	StatusCode int
	Delivered  bool
}

// ValidateURL checks that rawURL is an absolute http or https URL with a host.
func ValidateURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid --webhook-url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("invalid --webhook-url %q: scheme must be http or https", rawURL)
	}
	if u.Host == "" {
		return fmt.Errorf("invalid --webhook-url %q: missing host", rawURL)
	}
	return nil
}

// retryable reports whether an HTTP status should be retried. Only transient
// server-side failures are retried; other 4xx responses fail immediately.
func retryable(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || (status >= 500 && status <= 599)
}

// Post sends payload as JSON to the webhook, retrying transient failures
// (network errors, 408, 429 and 5xx) with exponential backoff, bounded by
// Attempts and Timeout. It returns an error unless the webhook answers 2xx.
// The token value is never included in errors.
func Post(ctx context.Context, opts Options, payload Payload) (Result, error) {
	if err := ValidateURL(opts.URL); err != nil {
		return Result{}, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	attempts := opts.Attempts
	if attempts <= 0 {
		attempts = DefaultAttempts
	}
	backoff := opts.Backoff
	if backoff <= 0 {
		backoff = DefaultBackoff
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	body, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return Result{}, err
	}
	body = append(body, '\n')
	var res Result
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		res.Attempts = attempt
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, opts.URL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return res, fmt.Errorf("build webhook request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "agent-catalog")
		req.Header.Set("X-Agent-Catalog-Event", "attestation-expiry")
		if tok := strings.TrimSpace(opts.Token); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("webhook POST failed: %s", redact(err.Error(), opts.Token))
			res.StatusCode = 0
		} else {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBody))
			resp.Body.Close()
			cancel()
			res.StatusCode = resp.StatusCode
			if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
				res.Delivered = true
				return res, nil
			}
			lastErr = fmt.Errorf("webhook returned HTTP %d: %s", resp.StatusCode, redact(quoteSnippet(snippet), opts.Token))
			if !retryable(resp.StatusCode) {
				return res, lastErr
			}
		}
		if attempt < attempts {
			wait := backoff * time.Duration(1<<(attempt-1))
			sleep(wait)
		}
	}
	return res, fmt.Errorf("webhook delivery failed after %d attempt(s): %w", res.Attempts, lastErr)
}

func quoteSnippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > maxErrorBody {
		s = s[:maxErrorBody] + "..."
	}
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	return s
}

// redact removes the bearer token (if any) from a message.
func redact(msg, token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return msg
	}
	return strings.ReplaceAll(msg, token, "[REDACTED]")
}

// ReadTokenFile loads a webhook bearer token from path. The token must be
// non-empty and contain no whitespace. The file content is never echoed.
func ReadTokenFile(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("read webhook token file: %w", err)
	}
	if info.Size() > 4096 {
		return "", fmt.Errorf("webhook token file %s is too large (max 4096 bytes)", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read webhook token file: %w", err)
	}
	tok := strings.TrimSpace(string(data))
	if tok == "" {
		return "", fmt.Errorf("webhook token file %s is empty", path)
	}
	if strings.ContainsAny(tok, " \t\r\n") {
		return "", fmt.Errorf("webhook token in %s must not contain whitespace", path)
	}
	return tok, nil
}
