package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amirhosseing/agent-catalog/internal/catalog"
)

func testReport() (catalog.ExpiryReport, catalog.Summary) {
	rep := catalog.ExpiryReport{
		GeneratedAt: "2026-12-22T00:00:00Z", Today: "2026-12-22", ExpiringBefore: "2026-12-29",
		Total: 2, ExpiredCount: 1, ExpiringCount: 1,
		Expired:  []catalog.ExpiryEntry{{Kind: "agent", ID: "agent:release-agent", Name: "release-agent", Owner: "ops", Expires: "2026-12-10", DaysLeft: -12, Status: "expired"}},
		Expiring: []catalog.ExpiryEntry{{Kind: "mcp", ID: "mcp:https://mcp.example.test/mcp", Name: "docs", Owner: "platform-sec", Expires: "2026-12-31", DaysLeft: 9, Status: "expiring"}},
	}
	sum := catalog.Summary{Agents: 2, MCPServers: 2, Skills: 2, Attested: 2, Expired: 1}
	return rep, sum
}

func TestBuildPayloadShape(t *testing.T) {
	rep, sum := testReport()
	p := BuildPayload("0.3.0", rep, sum, true)
	if p.Schema != PayloadSchema || p.Tool != "agent-catalog" || p.ToolVersion != "0.3.0" || p.Status != "expired" {
		t.Errorf("payload header = %+v", p)
	}
	if p.ExpiredCount != 1 || p.ExpiringCount != 1 || p.Expired[0].ID != "agent:release-agent" || p.Expiring[0].ID != "mcp:https://mcp.example.test/mcp" {
		t.Errorf("payload entries = %+v", p)
	}
	if p.Stats == nil || p.Stats.Agents != 2 || p.Summary.Attested != 2 {
		t.Errorf("payload stats = %+v / %+v", p.Stats, p.Summary)
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic field order and expected JSON keys.
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"schema", "tool", "generated_at", "today", "expiring_before", "status", "expired_count", "expiring_count", "expired", "expiring", "stats", "summary"} {
		if _, ok := m[k]; !ok {
			t.Errorf("payload JSON missing %q", k)
		}
	}
	if !strings.HasPrefix(string(b), `{"schema":"agent-catalog.expiry-notification/v1","tool":"agent-catalog"`) {
		t.Errorf("field order not deterministic: %s", b)
	}
	// No stats when omitted; empty buckets are [] not null; status ok/warning.
	p2 := BuildPayload("", catalog.ExpiryReport{Expired: nil, Expiring: nil}, sum, false)
	if p2.Stats != nil || p2.Status != "ok" || p2.Expired == nil || p2.Expiring == nil {
		t.Errorf("ok payload = %+v", p2)
	}
	b2, _ := json.Marshal(p2)
	if !strings.Contains(string(b2), `"expired":[]`) || !strings.Contains(string(b2), `"expiring":[]`) || strings.Contains(string(b2), `"stats"`) {
		t.Errorf("empty payload JSON = %s", b2)
	}
	p3 := BuildPayload("", catalog.ExpiryReport{ExpiringCount: 1, Expiring: []catalog.ExpiryEntry{{ID: "x"}}}, sum, false)
	if p3.Status != "warning" {
		t.Errorf("warning status = %q", p3.Status)
	}
}

func TestPostSuccessAndAuthHeader(t *testing.T) {
	var got map[string]any
	var gotAuth, gotCT, gotEvent string
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotEvent = r.Header.Get("X-Agent-Catalog-Event")
		body, _ = io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	rep, sum := testReport()
	payload := BuildPayload("0.3.0", rep, sum, true)
	res, err := Post(context.Background(), Options{URL: srv.URL + "/hook", Token: "s3cr3t-token"}, payload)
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	if !res.Delivered || res.StatusCode != http.StatusNoContent || res.Attempts != 1 {
		t.Errorf("result = %+v", res)
	}
	if gotAuth != "Bearer s3cr3t-token" || gotCT != "application/json" || gotEvent != "attestation-expiry" {
		t.Errorf("headers auth=%q ct=%q event=%q", gotAuth, gotCT, gotEvent)
	}
	if got["schema"] != PayloadSchema || got["status"] != "expired" || got["expired_count"].(float64) != 1 {
		t.Errorf("posted payload = %v", got)
	}
	if got["stats"].(map[string]any)["agents"].(float64) != 2 {
		t.Errorf("stats missing in posted payload: %v", got["stats"])
	}
}

func TestPostRetriesOn503ThenSucceeds(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("try later"))
			return
		}
		if n == 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	var sleeps []time.Duration
	rep, sum := testReport()
	res, err := Post(context.Background(), Options{
		URL: srv.URL, Attempts: 3, Backoff: 10 * time.Millisecond, Timeout: 2 * time.Second,
		Sleep: func(d time.Duration) { sleeps = append(sleeps, d) },
	}, BuildPayload("0.3.0", rep, sum, false))
	if err != nil {
		t.Fatalf("Post with retries: %v", err)
	}
	if !res.Delivered || res.StatusCode != http.StatusOK || res.Attempts != 3 || calls.Load() != 3 {
		t.Errorf("result = %+v calls=%d", res, calls.Load())
	}
	// Exponential backoff between attempts.
	if len(sleeps) != 2 || sleeps[0] != 10*time.Millisecond || sleeps[1] != 20*time.Millisecond {
		t.Errorf("backoff sleeps = %v", sleeps)
	}
}

func TestPostRetriesExhausted(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream down"))
	}))
	defer srv.Close()
	rep, sum := testReport()
	res, err := Post(context.Background(), Options{
		URL: srv.URL, Token: "super-secret", Attempts: 3, Backoff: time.Millisecond, Timeout: time.Second,
		Sleep: func(time.Duration) {},
	}, BuildPayload("0.3.0", rep, sum, false))
	if err == nil || !strings.Contains(err.Error(), "after 3 attempt(s)") || !strings.Contains(err.Error(), "HTTP 502") {
		t.Fatalf("err = %v", err)
	}
	if res.Delivered || res.Attempts != 3 || res.StatusCode != http.StatusBadGateway || calls.Load() != 3 {
		t.Errorf("result = %+v calls=%d", res, calls.Load())
	}
	if strings.Contains(err.Error(), "super-secret") {
		t.Error("token leaked into error")
	}
}

func TestPostDoesNotRetryNonTransient4xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("bad token super-secret"))
	}))
	defer srv.Close()
	rep, sum := testReport()
	res, err := Post(context.Background(), Options{
		URL: srv.URL, Token: "super-secret", Attempts: 3, Backoff: time.Millisecond, Timeout: time.Second,
		Sleep: func(time.Duration) { t.Error("should not sleep between non-retryable attempts") },
	}, BuildPayload("0.3.0", rep, sum, false))
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 1 || res.Attempts != 1 {
		t.Errorf("4xx must not be retried: calls=%d attempts=%d", calls.Load(), res.Attempts)
	}
	if strings.Contains(err.Error(), "super-secret") {
		t.Errorf("token leaked into error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Errorf("expected redacted body echo: %v", err)
	}
}

func TestPostTimeoutAndRedirectNotFollowed(t *testing.T) {
	// Server that never answers within the per-attempt timeout.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer slow.Close()
	rep, sum := testReport()
	start := time.Now()
	res, err := Post(context.Background(), Options{
		URL: slow.URL, Attempts: 2, Timeout: 50 * time.Millisecond, Backoff: time.Millisecond,
		Sleep: func(time.Duration) {},
	}, BuildPayload("0.3.0", rep, sum, false))
	if err == nil || !strings.Contains(err.Error(), "after 2 attempt(s)") {
		t.Fatalf("timeout err = %v", err)
	}
	if res.Attempts != 2 || res.Delivered {
		t.Errorf("timeout result = %+v", res)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Errorf("timeouts not bounded: took %s", elapsed)
	}

	// Redirects are not followed (no POST forwarding to another host).
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	res, err = Post(context.Background(), Options{
		URL: redir.URL, Attempts: 1, Timeout: time.Second, Sleep: func(time.Duration) {},
	}, BuildPayload("0.3.0", rep, sum, false))
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Errorf("redirect err = %v", err)
	}
	if redirected.Load() != 0 {
		t.Error("webhook client followed a redirect")
	}
	if res.Delivered {
		t.Error("redirect must not count as delivered")
	}
}

func TestValidateURLAndTokenFile(t *testing.T) {
	for _, good := range []string{"http://127.0.0.1:8080/hook", "https://hooks.example.test/notify?x=1"} {
		if err := ValidateURL(good); err != nil {
			t.Errorf("ValidateURL(%q) = %v", good, err)
		}
	}
	for _, bad := range []string{"", "ftp://example.test/x", "file:///etc/passwd", "not a url", "http://", "/relative"} {
		if err := ValidateURL(bad); err == nil {
			t.Errorf("ValidateURL(%q) should fail", bad)
		}
	}
	dir := t.TempDir()
	tok := filepath.Join(dir, "token.txt")
	if err := os.WriteFile(tok, []byte("  abc123\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadTokenFile(tok); err != nil || got != "abc123" {
		t.Errorf("ReadTokenFile = %q, %v", got, err)
	}
	empty := filepath.Join(dir, "empty.txt")
	_ = os.WriteFile(empty, []byte(" \n"), 0o644)
	if _, err := ReadTokenFile(empty); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("empty token file = %v", err)
	}
	ws := filepath.Join(dir, "ws.txt")
	_ = os.WriteFile(ws, []byte("two words"), 0o644)
	if _, err := ReadTokenFile(ws); err == nil || !strings.Contains(err.Error(), "whitespace") {
		t.Errorf("whitespace token = %v", err)
	}
	big := filepath.Join(dir, "big.txt")
	_ = os.WriteFile(big, []byte(strings.Repeat("a", 5000)), 0o644)
	if _, err := ReadTokenFile(big); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("oversized token file = %v", err)
	}
	if _, err := ReadTokenFile(filepath.Join(dir, "missing.txt")); err == nil {
		t.Error("missing token file should fail")
	}
	// Invalid URL rejected by Post before any request.
	if _, err := Post(context.Background(), Options{URL: "ftp://x"}, Payload{}); err == nil {
		t.Error("Post with ftp URL should fail")
	}
}
