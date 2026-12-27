package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// setupExpiryCatalog imports the three examples, annotates one entry as expired
// and one as expiring relative to 2026-12-22, and returns the catalog path.
func setupExpiryCatalog(t *testing.T) (catalogPath, dir string) {
	t.Helper()
	catalogPath, dir = setupCatalog(t)
	if code, _, errOut := runCLI(t, "annotate", "--catalog", catalogPath,
		"mcp:https://mcp.example.test/mcp", "--owner", "platform-sec", "--expires", "2026-12-31", "--note", "annual review", "--now", "2026-12-20T00:00:00Z"); code != 0 {
		t.Fatalf("annotate docs: code=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "annotate", "--catalog", catalogPath,
		"skill:release-agent/deploy", "--expires", "2026-12-10", "--now", "2026-12-20T00:00:00Z"); code != 0 {
		t.Fatalf("annotate skill: code=%d stderr=%s", code, errOut)
	}
	return catalogPath, dir
}

func TestCycloneDXCLI(t *testing.T) {
	dir := t.TempDir()
	catalogPath := filepath.Join(dir, "catalog.json")
	bom := example("ai-bom.cdx.json")

	// Auto-detected CycloneDX AI-BOM import.
	code, out, errOut := runCLI(t, "import", "--catalog", catalogPath, "--now", "2026-12-22T00:00:00Z", bom)
	if code != 0 || !strings.Contains(out, "kind=cyclonedx") || !strings.Contains(out, "agents +2/~0") || !strings.Contains(out, "mcp +2/~0") || !strings.Contains(out, "skills +4/~0") {
		t.Fatalf("import ai-bom code=%d out=%s stderr=%s", code, out, errOut)
	}
	// Re-import is idempotent.
	before, err := os.ReadFile(catalogPath)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t, "import", "--catalog", catalogPath, "--now", "2026-12-22T00:00:00Z", bom)
	if code != 0 || !strings.Contains(out, "agents +0/~0") || !strings.Contains(out, "mcp +0/~0") || !strings.Contains(out, "skills +0/~0") {
		t.Errorf("re-import ai-bom code=%d out=%s stderr=%s", code, out, errOut)
	}
	if after, _ := os.ReadFile(catalogPath); string(before) != string(after) {
		t.Error("idempotent re-import changed the catalog file")
	}

	// list/show/export/diff work on CycloneDX entries.
	code, res := listJSON(t, catalogPath, "--source", "cyclonedx")
	if code != 0 || len(res.Agents) != 2 || len(res.MCPServers) != 2 || len(res.Skills) != 4 {
		t.Errorf("list --source cyclonedx: code=%d res=%+v", code, res)
	}
	code, out, _ = runCLI(t, "show", "--catalog", catalogPath, "mcp:https://mcp.example.test/mcp")
	if code != 0 || !strings.Contains(out, `"cdx_bom_ref": "app-docs-mcp"`) || !strings.Contains(out, `"cdx_sha256"`) || !strings.Contains(out, `"source": "cyclonedx"`) {
		t.Errorf("show cyclonedx mcp: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "show", "--catalog", catalogPath, "agent:https://agent.example.test/.well-known/agent-card.json")
	if code != 0 || !strings.Contains(out, `"expires": "2026-12-31"`) || !strings.Contains(out, `"owner": "platform-sec"`) {
		t.Errorf("show cyclonedx agent attestation: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "show", "--catalog", catalogPath, "skill:example-ai-vendor/fraud-classifier")
	if code != 0 || !strings.Contains(out, `"kind": "model"`) || !strings.Contains(out, `"cdx_supplier": "Example AI Vendor"`) {
		t.Errorf("show cyclonedx model skill: code=%d out=%s", code, out)
	}
	exportPath := filepath.Join(dir, "export.json")
	if code, _, errOut := runCLI(t, "export", "--catalog", catalogPath, "--out", "json", "--output", exportPath); code != 0 {
		t.Fatalf("export cyclonedx code=%d stderr=%s", code, errOut)
	}
	if code, _, _ := runCLI(t, "diff", catalogPath, exportPath); code != 0 {
		t.Errorf("diff catalog vs export should be empty, code=%d", code)
	}
	// Forced --kind cyclonedx also works on a BOM without auto-detection.
	forced := filepath.Join(dir, "forced.json")
	if code, out, errOut := runCLI(t, "import", "--catalog", forced, "--kind", "cyclonedx", "--now", "2026-12-22T00:00:00Z", bom); code != 0 || !strings.Contains(out, "kind=cyclonedx") {
		t.Errorf("forced kind cyclonedx code=%d out=%s stderr=%s", code, out, errOut)
	}
	// Unsupported spec version fails cleanly and writes nothing.
	old := filepath.Join(dir, "old.cdx.json")
	if err := os.WriteFile(old, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.3","metadata":{"component":{"name":"x"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	oldCat := filepath.Join(dir, "old-catalog.json")
	if code, _, errOut := runCLI(t, "import", "--catalog", oldCat, old); code != 1 || !strings.Contains(errOut, "specVersion") {
		t.Errorf("unsupported specVersion code=%d stderr=%s", code, errOut)
	}
	if _, err := os.Stat(oldCat); err == nil {
		t.Error("failed CycloneDX import must not write a catalog")
	}
}

func TestCheckCLI(t *testing.T) {
	catalogPath, dir := setupExpiryCatalog(t)
	now := "2026-12-22T00:00:00Z"

	// Expired only, no window: one expired skill; --fail-on-expired => exit 2.
	code, out, errOut := runCLI(t, "check", "--catalog", catalogPath, "--now", now)
	if code != 0 || !strings.Contains(out, "expired=1 expiring=0 valid=1 total=2") || !strings.Contains(out, "EXPIRED  skill skill:release-agent/deploy expires=2026-12-10 days_left=-12") {
		t.Errorf("check default: code=%d out=%s stderr=%s", code, out, errOut)
	}
	code, out, _ = runCLI(t, "check", "--catalog", catalogPath, "--now", now, "--fail-on-expired")
	if code != 2 || !strings.Contains(out, "expired=1") {
		t.Errorf("check --fail-on-expired: code=%d out=%s", code, out)
	}
	// Window of 10 days includes the 2026-12-31 docs MCP (9 days left).
	code, out, _ = runCLI(t, "check", "--catalog", catalogPath, "--expiring-within", "10", "--now", now, "--fail-on-expired")
	if code != 2 || !strings.Contains(out, "expired=1 expiring=1 valid=0 total=2") || !strings.Contains(out, "EXPIRING mcp mcp:https://mcp.example.test/mcp expires=2026-12-31 days_left=9 owner=platform-sec") {
		t.Errorf("check window: code=%d out=%s", code, out)
	}
	// Window of 5 days excludes it.
	code, out, _ = runCLI(t, "check", "--catalog", catalogPath, "--expiring-within", "5", "--now", now, "--out", "json")
	if code != 0 || !strings.Contains(out, `"expired_count": 1`) || !strings.Contains(out, `"expiring_count": 0`) || !strings.Contains(out, `"valid_count": 1`) {
		t.Errorf("check 5-day window json: code=%d out=%s", code, out)
	}
	// Before any expiry: exit 0 even with --fail-on-expired. On 2026-12-01 the
	// deploy skill (2026-12-10) is 9 days away, inside a 10-day window.
	code, out, _ = runCLI(t, "check", "--catalog", catalogPath, "--now", "2026-12-01T00:00:00Z", "--fail-on-expired", "--expiring-within", "10", "--out", "json")
	var rep struct {
		Today         string `json:"today"`
		ExpiringCount int    `json:"expiring_count"`
		ExpiredCount  int    `json:"expired_count"`
		Expiring      []struct {
			ID string `json:"id"`
		} `json:"expiring"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &rep) != nil || rep.Today != "2026-12-01" || rep.ExpiredCount != 0 || rep.ExpiringCount != 1 || len(rep.Expiring) != 1 || rep.Expiring[0].ID != "skill:release-agent/deploy" {
		t.Errorf("check before expiry: code=%d out=%s", code, out)
	}
	// Expiry day is inclusive: on 2026-12-10 the deploy skill is still valid.
	if code, out, _ := runCLI(t, "check", "--catalog", catalogPath, "--now", "2026-12-10T23:59:59Z", "--fail-on-expired"); code != 0 || !strings.Contains(out, "expired=0") {
		t.Errorf("check on expiry date: code=%d out=%s", code, out)
	}
	// Empty catalog is clean.
	empty := filepath.Join(dir, "empty.json")
	if code, _, errOut := runCLI(t, "import", "--catalog", empty, example("agentir-manifest.json")); code != 0 {
		t.Fatalf("seed empty catalog: %s", errOut)
	}
	if code, out, _ := runCLI(t, "check", "--catalog", empty, "--fail-on-expired", "--expiring-within", "30"); code != 0 || !strings.Contains(out, "expired=0 expiring=0 valid=0 total=0") {
		t.Errorf("check unannotated catalog: code=%d out=%s", code, out)
	}
	// Error paths exit 1.
	for _, args := range [][]string{
		{"check", "--catalog", catalogPath, "--expiring-within", "-1"},
		{"check", "--catalog", catalogPath, "--now", "not-a-time"},
		{"check", "--catalog", catalogPath, "--out", "xml"},
		{"check", "--catalog", catalogPath, "extra"},
		{"check", "--catalog", filepath.Join(dir, "missing.json")},
	} {
		if code, _, _ := runCLI(t, args...); code != 1 {
			t.Errorf("check %v: code=%d, want 1", args, code)
		}
	}
}

func TestNotifyCLI(t *testing.T) {
	catalogPath, dir := setupExpiryCatalog(t)
	now := "2026-12-22T00:00:00Z"

	// --dry-run prints the payload and sends nothing. The default 7-day window
	// from 2026-12-22 ends 2026-12-29, so docs (2026-12-31) is not expiring yet.
	code, out, errOut := runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", "https://hooks.example.test/notify", "--dry-run", "--now", now)
	if code != 0 || !strings.Contains(out, `"schema": "agent-catalog.expiry-notification/v1"`) || !strings.Contains(out, `"status": "expired"`) || !strings.Contains(out, `"agent-catalog"`) {
		t.Fatalf("notify dry-run code=%d out=%s stderr=%s", code, out, errOut)
	}
	var dry map[string]any
	if err := json.Unmarshal([]byte(out), &dry); err != nil {
		t.Fatalf("dry-run payload is not JSON: %v\n%s", err, out)
	}
	if dry["expired_count"].(float64) != 1 || dry["expiring_count"].(float64) != 0 || dry["expiring_before"] != "2026-12-29" || dry["stats"] == nil {
		t.Errorf("dry-run payload = %v", dry)
	}
	// A 10-day window (cutoff 2027-01-01) includes docs (2026-12-31).
	code, out, _ = runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", "https://hooks.example.test/notify", "--dry-run", "--now", now, "--expiring-before", "10")
	if code != 0 || !strings.Contains(out, `"expiring_before": "2027-01-01"`) || !strings.Contains(out, `"expiring_count": 1`) || !strings.Contains(out, `"id": "mcp:https://mcp.example.test/mcp"`) {
		t.Errorf("notify dry-run 10-day window: code=%d out=%s", code, out)
	}
	// Dry run with --fail-on-expired exits 2; with --expiring-before 0 only expired entries.
	code, out, _ = runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", "https://hooks.example.test/notify", "--dry-run", "--now", now, "--fail-on-expired", "--expiring-before", "0")
	if code != 2 || !strings.Contains(out, `"expiring_count": 0`) || !strings.Contains(out, `"expired_count": 1`) {
		t.Errorf("notify dry-run fail-on-expired: code=%d out=%s", code, out)
	}
	// --stats=false omits stats.
	code, out, _ = runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", "https://hooks.example.test/notify", "--dry-run", "--now", now, "--stats=false")
	if code != 0 || strings.Contains(out, `"stats"`) {
		t.Errorf("notify --stats=false: code=%d out=%s", code, out)
	}

	// Webhook server: capture requests, fail the first two with 503/429 then succeed.
	var mu sync.Mutex
	var bodies [][]byte
	var authHeaders []string
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, body)
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		mu.Unlock()
		if r.URL.Path == "/flaky" && n <= 2 {
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
			} else {
				w.WriteHeader(http.StatusTooManyRequests)
			}
			return
		}
		if r.URL.Path == "/down" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tokFile := filepath.Join(dir, "webhook.token")
	if err := os.WriteFile(tokFile, []byte("hook-token-value\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Success with bearer token from --token-file.
	code, out, errOut = runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", srv.URL+"/ok", "--now", now, "--expiring-before", "10", "--token-file", tokFile)
	if code != 0 || !strings.Contains(out, "notified "+srv.URL+"/ok: HTTP 200 after 1 attempt(s)") || !strings.Contains(out, "expired=1 expiring=1") {
		t.Fatalf("notify success code=%d out=%s stderr=%s", code, out, errOut)
	}
	if strings.Contains(out+errOut, "hook-token-value") {
		t.Error("token leaked into command output")
	}
	mu.Lock()
	gotAuth := authHeaders[0]
	var posted map[string]any
	if err := json.Unmarshal(bodies[0], &posted); err != nil {
		t.Errorf("posted body not JSON: %v", err)
	}
	mu.Unlock()
	if gotAuth != "Bearer hook-token-value" {
		t.Errorf("Authorization header = %q", gotAuth)
	}
	if posted["schema"] != "agent-catalog.expiry-notification/v1" || posted["status"] != "expired" || posted["expired_count"].(float64) != 1 || posted["expiring_count"].(float64) != 1 {
		t.Errorf("posted payload = %v", posted)
	}
	expiredList := posted["expired"].([]any)
	if len(expiredList) != 1 || expiredList[0].(map[string]any)["id"] != "skill:release-agent/deploy" {
		t.Errorf("posted expired list = %v", expiredList)
	}
	expiringList := posted["expiring"].([]any)
	if len(expiringList) != 1 || expiringList[0].(map[string]any)["id"] != "mcp:https://mcp.example.test/mcp" || expiringList[0].(map[string]any)["owner"] != "platform-sec" {
		t.Errorf("posted expiring list = %v", expiringList)
	}
	stats := posted["stats"].(map[string]any)
	if stats["agents"].(float64) != 2 || stats["mcp_servers"].(float64) != 2 || stats["skills"].(float64) != 2 || stats["attested"].(float64) != 2 || stats["expired"].(float64) != 1 {
		t.Errorf("posted stats = %v", stats)
	}
	if posted["summary"].(map[string]any)["attested"].(float64) != 2 {
		t.Errorf("posted summary = %v", posted["summary"])
	}

	// 2. Retry on 503 then 429 then 200: three attempts.
	calls.Store(0)
	code, out, errOut = runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", srv.URL+"/flaky", "--now", now, "--attempts", "3", "--timeout", "2s")
	if code != 0 || !strings.Contains(out, "HTTP 200 after 3 attempt(s)") || calls.Load() != 3 {
		t.Errorf("notify retry code=%d out=%s stderr=%s calls=%d", code, out, errOut, calls.Load())
	}
	// 3. Exhausted retries exit 1 and never log the token.
	calls.Store(0)
	code, out, errOut = runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", srv.URL+"/down", "--now", now, "--attempts", "2", "--timeout", "2s", "--token-file", tokFile)
	if code != 1 || !strings.Contains(errOut, "after 2 attempt(s)") || !strings.Contains(errOut, "HTTP 502") || calls.Load() != 2 {
		t.Errorf("notify exhausted code=%d out=%s stderr=%s calls=%d", code, out, errOut, calls.Load())
	}
	if strings.Contains(out+errOut, "hook-token-value") {
		t.Error("token leaked into failure output")
	}
	// 4. --fail-on-expired delivers first, then exits 2.
	calls.Store(0)
	code, out, _ = runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", srv.URL+"/ok", "--now", now, "--fail-on-expired", "--expiring-before", "0")
	if code != 2 || !strings.Contains(out, "HTTP 200") || !strings.Contains(out, "expired=1 expiring=0") || calls.Load() != 1 {
		t.Errorf("notify fail-on-expired code=%d out=%s calls=%d", code, out, calls.Load())
	}
	// 5. No expired entries: --fail-on-expired exits 0.
	if code, out, _ := runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", srv.URL+"/ok", "--now", "2026-12-01T00:00:00Z", "--fail-on-expired"); code != 0 || !strings.Contains(out, "expired=0") {
		t.Errorf("notify before expiry code=%d out=%s", code, out)
	}

	// Error paths exit 1 without sending anything.
	calls.Store(0)
	for _, args := range [][]string{
		{"notify", "--catalog", catalogPath, "--now", now},
		{"notify", "--catalog", catalogPath, "--webhook-url", "ftp://example.test/hook", "--now", now},
		{"notify", "--catalog", catalogPath, "--webhook-url", "not-a-url", "--now", now},
		{"notify", "--catalog", catalogPath, "--webhook-url", srv.URL + "/ok", "--expiring-before", "-1"},
		{"notify", "--catalog", catalogPath, "--webhook-url", srv.URL + "/ok", "--attempts", "0"},
		{"notify", "--catalog", catalogPath, "--webhook-url", srv.URL + "/ok", "--attempts", "11"},
		{"notify", "--catalog", catalogPath, "--webhook-url", srv.URL + "/ok", "--timeout", "0s"},
		{"notify", "--catalog", catalogPath, "--webhook-url", srv.URL + "/ok", "--now", "bad"},
		{"notify", "--catalog", catalogPath, "--webhook-url", srv.URL + "/ok", "--token-file", filepath.Join(dir, "missing.tok")},
		{"notify", "--catalog", catalogPath, "--webhook-url", srv.URL + "/ok", "extra"},
		{"notify", "--catalog", filepath.Join(dir, "missing.json"), "--webhook-url", srv.URL + "/ok", "--now", now},
	} {
		if code, _, _ := runCLI(t, args...); code != 1 {
			t.Errorf("notify %v: code=%d, want 1", args, code)
		}
	}
	if calls.Load() != 0 {
		t.Errorf("invalid notify invocations sent %d request(s)", calls.Load())
	}
	// Empty token file / whitespace token.
	emptyTok := filepath.Join(dir, "empty.tok")
	_ = os.WriteFile(emptyTok, []byte("  \n"), 0o644)
	if code, _, errOut := runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", srv.URL+"/ok", "--token-file", emptyTok, "--now", now); code != 1 || !strings.Contains(errOut, "empty") {
		t.Errorf("empty token file code=%d stderr=%s", code, errOut)
	}
	wsTok := filepath.Join(dir, "ws.tok")
	_ = os.WriteFile(wsTok, []byte("two words"), 0o644)
	if code, _, errOut := runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", srv.URL+"/ok", "--token-file", wsTok, "--now", now); code != 1 || !strings.Contains(errOut, "whitespace") {
		t.Errorf("whitespace token code=%d stderr=%s", code, errOut)
	}
	// URL credentials and query strings are not echoed in the success line.
	code, out, _ = runCLI(t, "notify", "--catalog", catalogPath, "--webhook-url", strings.Replace(srv.URL, "http://", "http://user:pass@", 1)+"/ok?token=leakme", "--now", now)
	if code != 0 || strings.Contains(out, "leakme") || strings.Contains(out, "user:pass") {
		t.Errorf("notify URL redaction code=%d out=%s", code, out)
	}
}

func TestSignVerifyThresholdCLI(t *testing.T) {
	dir := t.TempDir()
	keys := map[string][2]string{} // name -> priv, pub
	for _, name := range []string{"a", "b", "c", "d"} {
		priv := filepath.Join(dir, name+"-private.pem")
		pub := filepath.Join(dir, name+"-public.pem")
		if code, _, errOut := runCLI(t, "keygen", "--private", priv, "--public", pub); code != 0 {
			t.Fatalf("keygen %s code=%d stderr=%s", name, code, errOut)
		}
		keys[name] = [2]string{priv, pub}
	}
	file := filepath.Join(dir, "artifact.json")
	if err := os.WriteFile(file, []byte("{\"payload\":\"threshold\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Two --key values write a .sig.json bundle.
	code, out, errOut := runCLI(t, "sign", "--key", keys["a"][0], "--key", keys["b"][0], "--now", "2026-12-27T00:00:00Z", file)
	if code != 0 || !strings.Contains(out, "Signed "+file+" with 2 keys") || !strings.Contains(out, "agent-catalog.signatures/v1") {
		t.Fatalf("multi-key sign code=%d out=%s stderr=%s", code, out, errOut)
	}
	if _, err := os.Stat(file + ".sig"); err == nil {
		t.Error("multi-key sign must not write a single .sig file")
	}
	rawBundle, err := os.ReadFile(file + ".sig.json")
	if err != nil {
		t.Fatalf("bundle missing: %v", err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(rawBundle, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle["schema"] != "agent-catalog.signatures/v1" || bundle["algorithm"] != "ed25519" || bundle["file"] != "artifact.json" || len(bundle["signatures"].([]any)) != 2 {
		t.Errorf("bundle doc = %v", bundle)
	}
	for _, sig := range bundle["signatures"].([]any) {
		m := sig.(map[string]any)
		for _, k := range []string{"key_id", "signed_at", "file", "sha256", "signature"} {
			if _, ok := m[k]; !ok {
				t.Errorf("bundle signature missing %q: %v", k, m)
			}
		}
		if m["signed_at"] != "2026-12-27T00:00:00Z" || m["file"] != "artifact.json" {
			t.Errorf("bundle signature fields = %v", m)
		}
	}

	// verify: default threshold = all supplied keys.
	code, out, errOut = runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], file)
	if code != 0 || !strings.Contains(out, "OK: signature verified") || !strings.Contains(out, "agent-catalog.signatures/v1") || !strings.Contains(out, "threshold 2-of-2, verified 2") {
		t.Errorf("verify 2-of-2 code=%d out=%s stderr=%s", code, out, errOut)
	}
	// --json result shape.
	code, out, _ = runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--public-key", keys["c"][1], "--threshold", "2", "--json", file)
	var vj map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &vj) != nil || vj["schema"] != "agent-catalog.signatures/v1" || vj["threshold"].(float64) != 2 || vj["required"].(float64) != 2 || vj["keys_supplied"].(float64) != 3 || len(vj["verified_key_ids"].([]any)) != 2 {
		t.Errorf("verify json code=%d out=%s", code, out)
	}
	// 2-of-3 with A+B, A+C (fails), B+C (fails), 3-of-3 (fails).
	if code, _, _ := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--public-key", keys["c"][1], "--threshold", "2", file); code != 0 {
		t.Error("2-of-3 with A+B should pass")
	}
	if code, _, errOut := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["c"][1], "--threshold", "2", file); code != 1 || !strings.Contains(errOut, "insufficient valid signatures: 1 of 2 required") {
		t.Errorf("2-of-3 with A+C should fail closed: code=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--public-key", keys["c"][1], "--threshold", "3", file); code != 1 || !strings.Contains(errOut, "insufficient valid signatures: 2 of 3 required") {
		t.Errorf("3-of-3 should fail closed: code=%d stderr=%s", code, errOut)
	}
	// Default threshold with 3 keys requires 3 signatures.
	if code, _, errOut := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--public-key", keys["c"][1], file); code != 1 || !strings.Contains(errOut, "insufficient valid signatures") {
		t.Errorf("default threshold with 3 keys: code=%d stderr=%s", code, errOut)
	}
	// Wrong keys.
	if code, _, errOut := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["d"][1], file); code != 1 || !strings.Contains(errOut, "1 of 2 required") {
		t.Errorf("wrong key: code=%d stderr=%s", code, errOut)
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", keys["d"][1], file); code != 1 {
		t.Error("unrelated key should fail")
	}
	// Invalid thresholds and missing keys.
	for _, args := range [][]string{
		{"verify", "--public-key", keys["a"][1], "--threshold", "2", file},
		{"verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--threshold", "-1", file},
		{"verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--threshold", "3", file},
		{"verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--threshold", "x", file},
		{"verify", "--threshold", "1", file},
		{"sign", "--key", keys["a"][0], "--key", filepath.Join(dir, "missing.pem"), filepath.Join(dir, "never.json")},
	} {
		if code, _, _ := runCLI(t, args...); code != 1 {
			t.Errorf("%v: code=%d, want 1", args, code)
		}
	}
	// Single-key sign still writes <file>.sig and verifies (backward compatible).
	single := filepath.Join(dir, "single.json")
	_ = os.WriteFile(single, []byte("single\n"), 0o644)
	if code, out, errOut := runCLI(t, "sign", "--key", keys["a"][0], "--now", "2026-12-27T00:00:00Z", single); code != 0 || !strings.Contains(out, "signature written to "+single+".sig") {
		t.Fatalf("single sign code=%d out=%s stderr=%s", code, out, errOut)
	}
	if _, err := os.Stat(single + ".sig.json"); err == nil {
		t.Error("single-key sign must not write a bundle")
	}
	if code, out, _ := runCLI(t, "verify", "--public-key", keys["a"][1], single); code != 0 || !strings.Contains(out, "threshold 1-of-1, verified 1") {
		t.Errorf("verify single code=%d out=%s", code, out)
	}
	if code, _, errOut := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--threshold", "2", single); code != 1 || !strings.Contains(errOut, "single signature sidecar provides 1 of 2") {
		t.Errorf("single sidecar 2-of-2: code=%d stderr=%s", code, errOut)
	}
	// Explicit --sig pointing at a bundle works; explicit --sig pointing at a single sidecar works.
	if code, _, _ := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--threshold", "2", "--sig", file+".sig.json", file); code != 0 {
		t.Error("explicit bundle --sig should pass")
	}
	// Bundle renamed to an explicit non-.sig.json path is treated as a single sidecar.
	renamed := filepath.Join(dir, "bundle-as.sig")
	if data, err := os.ReadFile(file + ".sig.json"); err == nil {
		_ = os.WriteFile(renamed, data, 0o644)
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--sig", renamed, file); code != 1 {
		t.Error("bundle content at an explicit non-bundle path must not verify as a single signature")
	}
	// Tampered artifact fails closed.
	tampered := filepath.Join(dir, "tampered.json")
	_ = os.WriteFile(tampered, []byte("{\"payload\":\"threshold\"} \n"), 0o644)
	if data, err := os.ReadFile(file + ".sig.json"); err == nil {
		_ = os.WriteFile(tampered+".sig.json", data, 0o644)
	}
	if code, _, errOut := runCLI(t, "verify", "--public-key", keys["a"][1], "--public-key", keys["b"][1], "--threshold", "2", tampered); code != 1 || !strings.Contains(errOut, "sha256 does not match") {
		t.Errorf("tampered bundle artifact code=%d stderr=%s", code, errOut)
	}

	// Import --verify-key repeatable + --threshold.
	signedInv := filepath.Join(dir, "inventory.json")
	copyFile(t, example("mcpmap-inventory.json"), signedInv)
	if code, _, errOut := runCLI(t, "sign", "--key", keys["a"][0], "--key", keys["b"][0], "--now", "2026-12-27T00:00:00Z", signedInv); code != 0 {
		t.Fatalf("sign inventory bundle: %s", errOut)
	}
	cat1 := filepath.Join(dir, "cat-threshold.json")
	code, out, errOut = runCLI(t, "import", "--catalog", cat1, "--now", "2026-12-27T00:00:00Z",
		"--verify-key", keys["a"][1], "--verify-key", keys["b"][1], "--verify-key", keys["c"][1], "--threshold", "2", signedInv)
	if code != 0 || !strings.Contains(out, "verified "+signedInv+": schema=agent-catalog.signatures/v1") || !strings.Contains(out, "threshold=2/3") || !strings.Contains(out, "kind=mcpmap") {
		t.Fatalf("import threshold code=%d out=%s stderr=%s", code, out, errOut)
	}
	// Insufficient threshold fails and writes nothing.
	cat2 := filepath.Join(dir, "cat-insufficient.json")
	if code, _, errOut := runCLI(t, "import", "--catalog", cat2, "--verify-key", keys["a"][1], "--verify-key", keys["c"][1], "--threshold", "2", signedInv); code != 1 || !strings.Contains(errOut, "insufficient valid signatures: 1 of 2 required") {
		t.Errorf("import insufficient threshold code=%d stderr=%s", code, errOut)
	}
	if _, err := os.Stat(cat2); err == nil {
		t.Error("failed threshold import must not write a catalog")
	}
	// Default threshold with 3 keys requires 3 (only 2 signed).
	if code, _, errOut := runCLI(t, "import", "--catalog", cat2, "--verify-key", keys["a"][1], "--verify-key", keys["b"][1], "--verify-key", keys["c"][1], signedInv); code != 1 || !strings.Contains(errOut, "2 of 3 required") {
		t.Errorf("import default threshold code=%d stderr=%s", code, errOut)
	}
	// Missing signature with a threshold: warn without --require-signature, fail with it.
	pre := filepath.Join(dir, "preflight.json")
	copyFile(t, example("agent-preflight-report.json"), pre)
	if code, _, errOut := runCLI(t, "import", "--catalog", filepath.Join(dir, "cat-warn.json"), "--verify-key", keys["a"][1], "--verify-key", keys["b"][1], "--threshold", "2", pre); code != 0 || !strings.Contains(errOut, "no detached signature") {
		t.Errorf("import unsigned optional threshold code=%d stderr=%s", code, errOut)
	}
	if code, _, errOut := runCLI(t, "import", "--catalog", filepath.Join(dir, "cat-req.json"), "--verify-key", keys["a"][1], "--verify-key", keys["b"][1], "--threshold", "2", "--require-signature", pre); code != 1 || !strings.Contains(errOut, "missing signature") {
		t.Errorf("import unsigned required threshold code=%d stderr=%s", code, errOut)
	}
	// Classic single .sig sidecar still verifies with --verify-key + --threshold 1.
	classic := filepath.Join(dir, "classic.json")
	copyFile(t, example("mcpmap-inventory.json"), classic)
	if code, _, errOut := runCLI(t, "sign", "--key", keys["a"][0], "--now", "2026-12-27T00:00:00Z", classic); code != 0 {
		t.Fatalf("classic sign: %s", errOut)
	}
	if code, out, errOut := runCLI(t, "import", "--catalog", filepath.Join(dir, "cat-classic.json"), "--now", "2026-12-27T00:00:00Z", "--verify-key", keys["a"][1], "--verify-key", keys["b"][1], "--threshold", "1", classic); code != 0 || !strings.Contains(out, "schema=agent-catalog.signature/v1") || !strings.Contains(out, "threshold=1/2") {
		t.Errorf("import classic single sig code=%d out=%s stderr=%s", code, out, errOut)
	}
	// Flag validation.
	for _, args := range [][]string{
		{"import", "--catalog", cat2, "--threshold", "1", signedInv},
		{"import", "--catalog", cat2, "--verify-key", keys["a"][1], "--threshold", "2", signedInv},
		{"import", "--catalog", cat2, "--verify-key", keys["a"][1], "--threshold", "-1", signedInv},
	} {
		if code, _, _ := runCLI(t, args...); code != 1 {
			t.Errorf("%v: code=%d, want 1", args, code)
		}
	}
}

func TestRotateCLI(t *testing.T) {
	dir := t.TempDir()
	privA, pubA := filepath.Join(dir, "a-private.pem"), filepath.Join(dir, "a-public.pem")
	privB, pubB := filepath.Join(dir, "b-private.pem"), filepath.Join(dir, "b-public.pem")
	privC, pubC := filepath.Join(dir, "c-private.pem"), filepath.Join(dir, "c-public.pem")
	for _, pair := range [][2]string{{privA, pubA}, {privB, pubB}, {privC, pubC}} {
		if code, _, errOut := runCLI(t, "keygen", "--private", pair[0], "--public", pair[1]); code != 0 {
			t.Fatalf("keygen: %s", errOut)
		}
	}
	exportPath := filepath.Join(dir, "export.json")
	_ = os.WriteFile(exportPath, []byte("{\"export\":true}\n"), 0o644)
	if code, _, errOut := runCLI(t, "sign", "--key", privA, "--now", "2026-12-20T00:00:00Z", exportPath); code != 0 {
		t.Fatalf("sign: %s", errOut)
	}
	// Rotate A -> B.
	code, out, errOut := runCLI(t, "rotate", "--old-key", privA, "--new-key", privB, "--now", "2026-12-27T00:00:00Z", exportPath)
	if code != 0 || !strings.Contains(out, "Rotated "+exportPath) || !strings.Contains(out, "bundle "+exportPath+".sig.json lists 1 signature(s)") {
		t.Fatalf("rotate code=%d out=%s stderr=%s", code, out, errOut)
	}
	if _, err := os.Stat(exportPath + ".sig"); !os.IsNotExist(err) {
		t.Errorf("old .sig should be removed, err=%v", err)
	}
	if code, out, _ := runCLI(t, "verify", "--public-key", pubB, exportPath); code != 0 || !strings.Contains(out, "2026-12-27T00:00:00Z") {
		t.Errorf("verify after rotate code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", pubA, exportPath); code != 1 {
		t.Error("old key must not verify after rotation")
	}
	// Rotating with the old key again is refused (old key is no longer a signer).
	if code, _, errOut := runCLI(t, "rotate", "--old-key", privA, "--new-key", privC, "--now", "2026-12-27T00:00:00Z", exportPath); code != 1 || !strings.Contains(errOut, "no signature from old key") {
		t.Errorf("rotate with stale old key code=%d stderr=%s", code, errOut)
	}
	// Missing flags / files exit 1.
	for _, args := range [][]string{
		{"rotate", "--old-key", privA, "--new-key", privB},
		{"rotate", "--old-key", privA, exportPath},
		{"rotate", "--new-key", privB, exportPath},
		{"rotate", "--old-key", privA, "--new-key", privB, "--now", "bad", exportPath},
		{"rotate", "--old-key", privA, "--new-key", privB, filepath.Join(dir, "missing.json")},
	} {
		if code, _, _ := runCLI(t, args...); code != 1 {
			t.Errorf("%v: code=%d, want 1", args, code)
		}
	}
	// Rotating multiple files is atomic: one bad file leaves all sidecars untouched.
	f1, f2 := filepath.Join(dir, "f1.json"), filepath.Join(dir, "f2.json")
	_ = os.WriteFile(f1, []byte("one\n"), 0o644)
	_ = os.WriteFile(f2, []byte("two\n"), 0o644)
	if code, _, _ := runCLI(t, "sign", "--key", privB, "--now", "2026-12-27T00:00:00Z", f1); code != 0 {
		t.Fatal("sign f1")
	}
	if code, _, _ := runCLI(t, "sign", "--key", privC, "--now", "2026-12-27T00:00:00Z", f2); code != 0 {
		t.Fatal("sign f2")
	}
	if code, _, _ := runCLI(t, "rotate", "--old-key", privB, "--new-key", privC, "--now", "2026-12-27T01:00:00Z", f1, f2); code != 1 {
		t.Errorf("multi-file rotate with mismatched old key should fail, code=%d", code)
	}
	if code, out, _ := runCLI(t, "verify", "--public-key", pubB, f1); code != 0 || !strings.Contains(out, "2026-12-27T00:00:00Z") {
		t.Errorf("f1 should be untouched after refused rotate: code=%d out=%s", code, out)
	}
	// Rotate both when they share a signer (2-of-2 bundle signed by B and C, rotate B -> A).
	shared := filepath.Join(dir, "shared.json")
	_ = os.WriteFile(shared, []byte("shared\n"), 0o644)
	if code, _, errOut := runCLI(t, "sign", "--key", privB, "--key", privC, "--now", "2026-12-27T00:00:00Z", shared); code != 0 {
		t.Fatalf("sign shared: %s", errOut)
	}
	if code, out, errOut := runCLI(t, "rotate", "--old-key", privB, "--new-key", privA, "--now", "2026-12-27T02:00:00Z", shared); code != 0 || !strings.Contains(out, "lists 2 signature(s)") {
		t.Fatalf("rotate bundle code=%d out=%s stderr=%s", code, out, errOut)
	}
	if code, out, _ := runCLI(t, "verify", "--public-key", pubA, "--public-key", pubC, "--threshold", "2", shared); code != 0 || !strings.Contains(out, "threshold 2-of-2, verified 2") {
		t.Errorf("verify rotated bundle code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI(t, "verify", "--public-key", pubB, "--public-key", pubC, "--threshold", "2", shared); code != 1 {
		t.Error("old B key must not verify rotated bundle")
	}
}

func TestMergeAndImportCatalogCLI(t *testing.T) {
	dir := t.TempDir()
	// Catalog A: standard examples, annotated docs MCP.
	catA := filepath.Join(dir, "team-a.json")
	if code, out, errOut := runCLI(t, "import", "--catalog", catA, "--now", "2026-12-18T00:00:00Z",
		example("mcpmap-inventory.json"), example("aig-snapshot.json"), example("agent-preflight-report.json")); code != 0 {
		t.Fatalf("import A code=%d out=%s stderr=%s", code, out, errOut)
	}
	if code, _, errOut := runCLI(t, "annotate", "--catalog", catA, "mcp:https://mcp.example.test/mcp", "--owner", "platform-sec", "--expires", "2026-12-31", "--now", "2026-12-20T00:00:00Z"); code != 0 {
		t.Fatalf("annotate A: %s", errOut)
	}
	// Catalog B: AI-BOM (overlaps on release-agent and docs MCP).
	catB := filepath.Join(dir, "team-b.json")
	if code, out, errOut := runCLI(t, "import", "--catalog", catB, "--now", "2026-12-21T00:00:00Z", example("ai-bom.cdx.json")); code != 0 {
		t.Fatalf("import B code=%d out=%s stderr=%s", code, out, errOut)
	}

	// merge --catalog OUT --source A --source B --label ... (federate alias behaves identically).
	for _, cmd := range []string{"merge", "federate"} {
		out := filepath.Join(dir, cmd+"-out.json")
		code, stdout, errOut := runCLI(t, cmd, "--catalog", out, "--source", catA, "--source", catB, "--now", "2026-12-27T00:00:00Z")
		if code != 0 || !strings.Contains(stdout, "federated") || !strings.Contains(stdout, "agents=3") || !strings.Contains(stdout, "mcp_servers=3") || !strings.Contains(stdout, "skills=6") {
			t.Fatalf("%s code=%d out=%s stderr=%s", cmd, code, stdout, errOut)
		}
		// Overlapping docs MCP: annotation kept, label provenance present, observations merged.
		_, showOut, _ := runCLI(t, "show", "--catalog", out, "mcp:https://mcp.example.test/mcp")
		if !strings.Contains(showOut, `"owner": "platform-sec"`) || !strings.Contains(showOut, `"expires": "2026-12-31"`) ||
			!strings.Contains(showOut, `"ref": "team-a.json"`) || !strings.Contains(showOut, `"ref": "team-b.json"`) ||
			!strings.Contains(showOut, `"source": "federated"`) ||
			!strings.Contains(showOut, `"server_name": "docs"`) || !strings.Contains(showOut, `"cdx_bom_ref": "app-docs-mcp"`) ||
			!strings.Contains(showOut, `"team-a.json"`) || !strings.Contains(showOut, `"team-b.json"`) {
			t.Errorf("%s merged docs MCP:\n%s", cmd, showOut)
		}
		// The catalog file records the federation sources with labels.
		rawOut, _ := os.ReadFile(out)
		if !strings.Contains(string(rawOut), `"kind": "federated"`) || !strings.Contains(string(rawOut), `"label": "team-a.json"`) || !strings.Contains(string(rawOut), `"label": "team-b.json"`) {
			t.Errorf("%s catalog missing federated source labels", cmd)
		}
		// list works over federated entries.
		if code, res := listJSON(t, out, "--text", "support-bot"); code != 0 || len(res.Agents) != 1 || res.Agents[0]["id"] != "agent:application/support-bot" {
			t.Errorf("%s list support-bot: code=%d res=%+v", cmd, code, res)
		}
	}
	// Deterministic output: the same merge command twice produces byte-identical
	// catalogs and entries sorted by ID. (Merging the sources in the opposite
	// order keeps the first source's field values on conflicts, matching the
	// import rule that existing non-empty fields win.)
	out1 := filepath.Join(dir, "merge-out.json")
	out2 := filepath.Join(dir, "merge-out-again.json")
	if c2, _, e2 := runCLI(t, "merge", "--catalog", out2, "--source", catA, "--source", catB, "--now", "2026-12-27T00:00:00Z"); c2 != 0 {
		t.Fatalf("second merge: %s", e2)
	}
	b1, _ := os.ReadFile(out1)
	b2, _ := os.ReadFile(out2)
	if string(b1) != string(b2) {
		t.Error("repeated merge produced different catalog bytes")
	}
	_, listOut, _ := runCLI(t, "list", "--catalog", out1, "--out", "json")
	var merged listResult
	if err := json.Unmarshal([]byte(listOut), &merged); err != nil {
		t.Fatalf("list merged: %v", err)
	}
	prev := ""
	for _, a := range merged.Agents {
		id := a["id"].(string)
		if id <= prev {
			t.Errorf("agents not sorted by ID: %q after %q", id, prev)
		}
		prev = id
	}
	prev = ""
	for _, m := range merged.MCPServers {
		id := m["id"].(string)
		if id <= prev {
			t.Errorf("mcp_servers not sorted by ID: %q after %q", id, prev)
		}
		prev = id
	}
	// Idempotent: re-merging the same sources into the merged catalog yields no diff.
	code, stdout, errOut := runCLI(t, "merge", "--catalog", out1, "--source", catA, "--source", catB, "--now", "2026-12-28T00:00:00Z")
	if code != 0 || !strings.Contains(stdout, "agents +0/~0 mcp +0/~0 skills +0/~0") {
		t.Errorf("re-merge code=%d out=%s stderr=%s", code, stdout, errOut)
	}
	if code, out, _ := runCLI(t, "diff", out1, out2); code != 0 {
		t.Errorf("re-merged catalog differs: code=%d out=%s", code, out)
	}

	// import auto-detects agent-catalog/v1 catalogs and federates them with --label.
	imported := filepath.Join(dir, "imported.json")
	code, stdout, errOut = runCLI(t, "import", "--catalog", imported, "--now", "2026-12-27T00:00:00Z",
		example("mcpmap-inventory.json"), catB)
	if code != 0 || !strings.Contains(stdout, "kind=mcpmap") || !strings.Contains(stdout, "kind=catalog (federated)") {
		t.Fatalf("import with catalog: code=%d out=%s stderr=%s", code, stdout, errOut)
	}
	// import --label labels federated sources.
	labeled := filepath.Join(dir, "labeled.json")
	if code, stdout, errOut = runCLI(t, "import", "--catalog", labeled, "--label", "team-b", "--now", "2026-12-27T00:00:00Z", catB); code != 0 || !strings.Contains(stdout, "kind=catalog (federated)") {
		t.Fatalf("import --label: code=%d out=%s stderr=%s", code, stdout, errOut)
	}
	labeledRaw, err := os.ReadFile(labeled)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(labeledRaw), `"label": "team-b"`) || !strings.Contains(string(labeledRaw), `"federated_from"`) {
		t.Errorf("import --label provenance missing from catalog:\n%s", labeledRaw)
	}
	_, showOut, _ := runCLI(t, "show", "--catalog", labeled, "mcp:https://mcp.example.test/mcp")
	if !strings.Contains(showOut, `"ref": "team-b"`) {
		t.Errorf("import --label provenance missing from observation:\n%s", showOut)
	}
	// import a catalog that was itself federated from a single labeled source:
	// the label is inherited by default.
	relabeled := filepath.Join(dir, "relabeled.json")
	if code, _, errOut := runCLI(t, "import", "--catalog", relabeled, "--now", "2026-12-27T01:00:00Z", labeled); code != 0 {
		t.Fatalf("import federated catalog: %s", errOut)
	}
	relabeledRaw, err := os.ReadFile(relabeled)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(relabeledRaw), `"label": "team-b"`) || strings.Contains(string(relabeledRaw), `"label": "labeled.json"`) {
		t.Errorf("inherited label missing from federated source record:\n%s", relabeledRaw)
	}
	_, showOut, _ = runCLI(t, "show", "--catalog", relabeled, "mcp:https://mcp.example.test/mcp")
	if !strings.Contains(showOut, `"ref": "team-b"`) || strings.Contains(showOut, `"ref": "labeled.json"`) {
		t.Errorf("inherited label missing from observation:\n%s", showOut)
	}
	// Forcing --kind catalog works on any catalog file.
	forced := filepath.Join(dir, "forced.json")
	if code, stdout, errOut = runCLI(t, "import", "--catalog", forced, "--kind", "catalog", "--now", "2026-12-27T00:00:00Z", catA); code != 0 || !strings.Contains(stdout, "kind=catalog (federated)") {
		t.Errorf("forced catalog import code=%d out=%s stderr=%s", code, stdout, errOut)
	}
	// Error paths.
	for _, args := range [][]string{
		{"merge", "--catalog", out1},
		{"federate", "--catalog", out1},
		{"merge", "--catalog", out1, "--source", filepath.Join(dir, "missing.json")},
		{"merge", "--catalog", out1, "--source", example("mcpmap-inventory.json")},
		{"merge", "--catalog", out1, "--source", catA, "--now", "bad"},
		{"import", "--catalog", out1, "--label", "x", example("mcpmap-inventory.json"), filepath.Join(dir, "missing.json")},
	} {
		if code, _, _ := runCLI(t, args...); code != 1 {
			t.Errorf("%v: code=%d, want 1", args, code)
		}
	}
}
