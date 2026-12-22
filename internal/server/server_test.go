package server

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Amirhosseing/agent-catalog/internal/catalog"
)

func testCatalog() *catalog.Catalog {
	c := catalog.New()
	c.UpdatedAt = "2026-12-20T00:00:00Z"
	c.Agents = []catalog.Agent{
		{
			ID: "agent:alpha", Name: "alpha <script>alert(1)</script>", Kind: "coding-agent", Owner: "team-a",
			Source: "mcpmap", InternetExposed: true, Environment: "prod",
			Attestation: &catalog.Attestation{Owner: "team-a", Expires: "2026-12-31", Note: "reviewed", UpdatedAt: "2026-12-20T00:00:00Z"},
		},
		{
			ID: "agent:beta", Name: "beta", Kind: "a2a", Source: "aig", URL: "https://beta.example.test/card",
			Environment: "prod",
		},
	}
	c.MCPServers = []catalog.MCPServer{
		{
			ID: "mcp:https://mcp.example.test/mcp", Name: "docs (mcp.example.test)", URL: "https://mcp.example.test/mcp",
			Transport: "streamable", State: "reachable", Auth: "unauthenticated", Owner: "team-b", Source: "mcpmap",
			InternetExposed: true, Environment: "prod", Tools: []catalog.Tool{{Name: "search_docs"}},
			Attestation: &catalog.Attestation{Expires: "2026-01-01"},
		},
		{
			ID: "mcp:local-lint", Name: "local-lint", Transport: "stdio", State: "candidate", Source: "agent-preflight",
			Environment: "dev",
		},
	}
	c.Skills = []catalog.Skill{
		{
			ID: "skill:alpha/deploy", Name: "deploy", Kind: "a2a", Owner: "alpha", AgentName: "alpha", Source: "mcpmap",
			Tags: []string{"release"}, Attestation: &catalog.Attestation{Owner: "alpha", Expires: "2026-12-22"},
		},
		{
			ID: "skill:alpha/rollback", Name: "rollback", Kind: "a2a", Owner: "alpha", AgentName: "alpha", Source: "mcpmap",
		},
	}
	c.Normalize()
	return c
}

type entriesResp struct {
	Schema string `json:"schema"`
	Query  struct {
		Kind          string `json:"kind"`
		Text          string `json:"text"`
		Source        string `json:"source"`
		Owner         string `json:"owner"`
		Exposed       bool   `json:"exposed"`
		Expired       bool   `json:"expired"`
		ExpiresBefore string `json:"expiring_before"`
		Limit         int    `json:"limit"`
		Now           string `json:"now"`
	} `json:"query"`
	Counts struct {
		Agents     int `json:"agents"`
		MCPServers int `json:"mcp_servers"`
		Skills     int `json:"skills"`
		Total      int `json:"total"`
	} `json:"counts"`
	Agents     []map[string]any `json:"agents"`
	MCPServers []map[string]any `json:"mcp_servers"`
	Skills     []map[string]any `json:"skills"`
}

func get(t *testing.T, h http.Handler, method, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeEntries(t *testing.T, rec *httptest.ResponseRecorder) entriesResp {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	var out entriesResp
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode entries: %v body=%s", err, rec.Body.String())
	}
	return out
}

func TestHealthzStatsAndHeaders(t *testing.T) {
	h := NewHandler(testCatalog(), "0.2.0", "")
	rec := get(t, h, http.MethodGet, "/healthz", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("content-type = %q", ct)
	}
	for _, hdr := range []string{"X-Content-Type-Options", "Content-Security-Policy", "Cache-Control", "Referrer-Policy", "X-Frame-Options"} {
		if rec.Header().Get(hdr) == "" {
			t.Errorf("missing header %s", hdr)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP = %q", csp)
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["status"] != "ok" || health["service"] != "agent-catalog" || health["version"] != "0.2.0" ||
		health["schema"] != "agent-catalog/v1" || health["read_only"] != true || health["entries"] != float64(6) {
		t.Errorf("healthz = %v", health)
	}

	rec = get(t, h, http.MethodGet, "/api/stats", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d", rec.Code)
	}
	var stats struct {
		Schema  string `json:"schema"`
		Sources int    `json:"sources"`
		Summary struct {
			Agents          int `json:"agents"`
			MCPServers      int `json:"mcp_servers"`
			Skills          int `json:"skills"`
			InternetExposed int `json:"internet_exposed"`
			Attested        int `json:"attested"`
			Expired         int `json:"expired"`
		} `json:"summary"`
		Agents     int    `json:"agents"`
		MCPServers int    `json:"mcp_servers"`
		Skills     int    `json:"skills"`
		UpdatedAt  string `json:"updated_at"`
		ReadOnly   bool   `json:"read_only"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Schema != "agent-catalog/v1" || stats.Agents != 2 || stats.MCPServers != 2 || stats.Skills != 2 ||
		stats.Summary.InternetExposed != 2 || stats.Summary.Attested != 3 || stats.UpdatedAt != "2026-12-20T00:00:00Z" || !stats.ReadOnly {
		t.Errorf("stats = %+v", stats)
	}
	// Expired depends on the real clock (2026-01-01 is in the past, 2026-12-31 is not as of this release).
	if stats.Summary.Expired < 1 {
		t.Errorf("expected at least one expired attestation, got %d", stats.Summary.Expired)
	}

	// HEAD works and returns no body in a real server (recorder still sees writes, so just check status).
	if rec := get(t, h, http.MethodHead, "/healthz", nil); rec.Code != http.StatusOK {
		t.Errorf("HEAD healthz status = %d", rec.Code)
	}
}

func TestEntriesFiltersAndShape(t *testing.T) {
	h := NewHandler(testCatalog(), "0.2.0", "")

	// Unfiltered: all entries, empty arrays are [] not null.
	rec := get(t, h, http.MethodGet, "/api/entries", nil)
	body := rec.Body.String()
	if strings.Contains(body, `"agents": null`) || strings.Contains(body, `"skills": null`) {
		t.Errorf("arrays must be [] not null: %s", body)
	}
	all := decodeEntries(t, rec)
	if all.Schema != "agent-catalog/v1" || all.Counts.Total != 6 || all.Counts.Agents != 2 || all.Counts.MCPServers != 2 || all.Counts.Skills != 2 {
		t.Errorf("unfiltered = %+v", all)
	}
	if all.Query.Limit != 1000 {
		t.Errorf("default limit = %d", all.Query.Limit)
	}

	cases := []struct {
		name  string
		query string
		check func(t *testing.T, r entriesResp)
	}{
		{"kind mcp", "kind=mcp", func(t *testing.T, r entriesResp) {
			if r.Counts.Agents != 0 || r.Counts.MCPServers != 2 || r.Counts.Skills != 0 || r.Counts.Total != 2 {
				t.Errorf("counts = %+v", r.Counts)
			}
		}},
		{"kind alias mcpserver", "kind=mcpserver", func(t *testing.T, r entriesResp) {
			if r.Counts.MCPServers != 2 || r.Counts.Total != 2 {
				t.Errorf("counts = %+v", r.Counts)
			}
		}},
		{"kind skill", "kind=skill", func(t *testing.T, r entriesResp) {
			if r.Counts.Skills != 2 || r.Counts.Total != 2 {
				t.Errorf("counts = %+v", r.Counts)
			}
		}},
		{"text docs", "text=docs", func(t *testing.T, r entriesResp) {
			if r.Counts.MCPServers != 1 || r.Counts.Total != 1 || r.MCPServers[0]["id"] != "mcp:https://mcp.example.test/mcp" {
				t.Errorf("result = %+v", r)
			}
		}},
		{"q alias", "q=rollback", func(t *testing.T, r entriesResp) {
			if r.Counts.Skills != 1 || r.Skills[0]["id"] != "skill:alpha/rollback" {
				t.Errorf("result = %+v", r)
			}
		}},
		{"source aig", "source=aig", func(t *testing.T, r entriesResp) {
			if r.Counts.Agents != 1 || r.Counts.Total != 1 || r.Agents[0]["id"] != "agent:beta" {
				t.Errorf("result = %+v", r)
			}
		}},
		{"owner team-b", "owner=team-b", func(t *testing.T, r entriesResp) {
			if r.Counts.MCPServers != 1 || r.Counts.Total != 1 || r.MCPServers[0]["id"] != "mcp:https://mcp.example.test/mcp" {
				t.Errorf("result = %+v", r)
			}
		}},
		{"exposed", "exposed=true", func(t *testing.T, r entriesResp) {
			// Exposure applies to agents and MCP servers; skills have no exposure field.
			if r.Counts.Agents != 1 || r.Counts.MCPServers != 1 || r.Counts.Skills != 2 || r.Counts.Total != 4 {
				t.Errorf("counts = %+v", r.Counts)
			}
		}},
		{"state", "state=candidate", func(t *testing.T, r entriesResp) {
			if r.Counts.MCPServers != 1 || r.MCPServers[0]["id"] != "mcp:local-lint" {
				t.Errorf("result = %+v", r)
			}
		}},
		{"tag", "tag=search_docs", func(t *testing.T, r entriesResp) {
			if r.Counts.MCPServers != 1 || r.MCPServers[0]["id"] != "mcp:https://mcp.example.test/mcp" {
				t.Errorf("result = %+v", r)
			}
		}},
		{"environment", "environment=prod", func(t *testing.T, r entriesResp) {
			if r.Counts.Agents != 2 || r.Counts.MCPServers != 1 || r.Counts.Total != 3 {
				t.Errorf("counts = %+v", r.Counts)
			}
		}},
		{"limit per kind", "limit=1", func(t *testing.T, r entriesResp) {
			if r.Counts.Agents != 1 || r.Counts.MCPServers != 1 || r.Counts.Skills != 1 || r.Counts.Total != 3 || r.Query.Limit != 1 {
				t.Errorf("counts = %+v query=%+v", r.Counts, r.Query)
			}
		}},
		{"expired before today", "expired=true&now=2026-12-22T00:00:00Z", func(t *testing.T, r entriesResp) {
			// Only the docs MCP (expires 2026-01-01) is expired on 2026-12-22; 2026-12-22 itself is still valid.
			if r.Counts.Total != 1 || r.Counts.MCPServers != 1 || r.MCPServers[0]["id"] != "mcp:https://mcp.example.test/mcp" {
				t.Errorf("result = %+v", r)
			}
			if r.Query.Now != "2026-12-22T00:00:00Z" || !r.Query.Expired {
				t.Errorf("query echo = %+v", r.Query)
			}
		}},
		{"expired after all", "expired=true&now=2027-01-01T00:00:00Z", func(t *testing.T, r entriesResp) {
			if r.Counts.Total != 3 || r.Counts.Agents != 1 || r.Counts.MCPServers != 1 || r.Counts.Skills != 1 {
				t.Errorf("counts = %+v", r.Counts)
			}
		}},
		{"expiring before inclusive", "expiring_before=2026-12-22&now=2026-12-22T00:00:00Z", func(t *testing.T, r entriesResp) {
			// docs MCP (2026-01-01) and deploy skill (2026-12-22) expire on or before 2026-12-22.
			if r.Counts.Total != 2 || r.Counts.MCPServers != 1 || r.Counts.Skills != 1 {
				t.Errorf("counts = %+v", r.Counts)
			}
		}},
		{"expiring before hyphen alias", "expiring-before=2026-12-31", func(t *testing.T, r entriesResp) {
			if r.Counts.Total != 3 || r.Counts.Agents != 1 || r.Counts.MCPServers != 1 || r.Counts.Skills != 1 {
				t.Errorf("counts = %+v", r.Counts)
			}
		}},
		{"combined kind owner expired", "kind=mcp&owner=team-b&expired=true&now=2027-01-01T00:00:00Z", func(t *testing.T, r entriesResp) {
			if r.Counts.Total != 1 || r.MCPServers[0]["id"] != "mcp:https://mcp.example.test/mcp" {
				t.Errorf("result = %+v", r)
			}
		}},
		{"no match", "text=no-such-entry", func(t *testing.T, r entriesResp) {
			if r.Counts.Total != 0 || r.Agents == nil || r.MCPServers == nil || r.Skills == nil {
				t.Errorf("result = %+v", r)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := get(t, h, http.MethodGet, "/api/entries?"+tc.query, nil)
			tc.check(t, decodeEntries(t, rec))
		})
	}

	// Invalid parameters return 400 JSON errors.
	for _, q := range []string{
		"limit=0", "limit=-1", "limit=abc", "limit=999999",
		"exposed=maybe", "expired=2",
		"expiring_before=2026-13-40", "expiring_before=bad",
		"now=not-a-time",
	} {
		rec := get(t, h, http.MethodGet, "/api/entries?"+q, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("query %q status = %d, want 400 (body=%s)", q, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("query %q missing error body: %s", q, rec.Body.String())
		}
	}
}

func TestEntryByID(t *testing.T) {
	h := NewHandler(testCatalog(), "0.2.0", "")
	// MCP ID contains slashes.
	rec := get(t, h, http.MethodGet, "/api/entries/mcp:https://mcp.example.test/mcp", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("mcp entry status = %d body=%s", rec.Code, rec.Body.String())
	}
	var mcp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &mcp); err != nil {
		t.Fatal(err)
	}
	if mcp["id"] != "mcp:https://mcp.example.test/mcp" || mcp["server_name"] != nil || mcp["state"] != "reachable" {
		t.Errorf("mcp entry = %v", mcp)
	}
	if att, ok := mcp["attestation"].(map[string]any); !ok || att["expires"] != "2026-01-01" {
		t.Errorf("mcp attestation = %v", mcp["attestation"])
	}

	// Skill ID contains a slash; also works percent-encoded.
	for _, path := range []string{"/api/entries/skill:alpha/deploy", "/api/entries/skill:alpha%2Fdeploy"} {
		rec := get(t, h, http.MethodGet, path, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("%s status = %d body=%s", path, rec.Code, rec.Body.String())
		}
		var sk map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &sk); err != nil || sk["id"] != "skill:alpha/deploy" {
			t.Errorf("%s entry = %v err=%v", path, sk, err)
		}
	}
	rec = get(t, h, http.MethodGet, "/api/entries/agent:beta", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"id": "agent:beta"`) {
		t.Errorf("agent entry status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = get(t, h, http.MethodGet, "/api/entries/nope", nil)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("missing entry status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = get(t, h, http.MethodGet, "/api/entries/", nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("empty id status=%d", rec.Code)
	}
}

func TestHTMLPageOfflineSafeAndSearchable(t *testing.T) {
	h := NewHandler(testCatalog(), "0.2.0", "")
	rec := get(t, h, http.MethodGet, "/", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("index status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("content-type = %q", ct)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "script-src") {
		t.Errorf("CSP = %q", csp)
	}
	body := rec.Body.String()
	for _, want := range []string{"Agent Catalog", "v0.2.0", "docs (mcp.example.test)", "local-lint", "skill:alpha/deploy", "team-a", "2026-12-31 (valid)", "2026-01-01 (expired)"} {
		if !strings.Contains(body, want) {
			t.Errorf("index missing %q", want)
		}
	}
	// Text-only rendering: no scripts, no external resource loads, no raw injected HTML.
	lower := strings.ToLower(body)
	for _, bad := range []string{"<script", "<img", "<iframe", "src=\"http", "href=\"http", "@import", "url(http"} {
		if strings.Contains(lower, bad) {
			t.Errorf("index contains disallowed %q", bad)
		}
	}
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Error("entry name was not HTML-escaped")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("expected escaped entry name in HTML")
	}

	// Server-side search via GET form parameters.
	rec = get(t, h, http.MethodGet, "/?q=docs", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("search status = %d", rec.Code)
	}
	body = rec.Body.String()
	if !strings.Contains(body, "1 matching entries") || !strings.Contains(body, "docs (mcp.example.test)") || strings.Contains(body, "local-lint") {
		t.Errorf("search q=docs did not filter correctly")
	}
	rec = get(t, h, http.MethodGet, "/?kind=skill&owner=alpha", nil)
	body = rec.Body.String()
	if !strings.Contains(body, "2 matching entries") || !strings.Contains(body, "skill:alpha/deploy") || strings.Contains(body, "agent:beta") {
		t.Errorf("kind/owner filter did not filter correctly")
	}
	rec = get(t, h, http.MethodGet, "/?expired=true&now=2026-12-22T00:00:00Z", nil)
	body = rec.Body.String()
	if !strings.Contains(body, "1 matching entries") || !strings.Contains(body, "mcp:https://mcp.example.test/mcp") || strings.Contains(body, "agent:alpha") {
		t.Errorf("expired filter did not filter correctly")
	}
	rec = get(t, h, http.MethodGet, "/?expiring_before=2026-12-22&now=2026-12-22T00:00:00Z", nil)
	body = rec.Body.String()
	if !strings.Contains(body, "2 matching entries") {
		t.Errorf("expiring_before filter did not filter correctly")
	}
	rec = get(t, h, http.MethodGet, "/?limit=bad", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Invalid filter") {
		t.Errorf("invalid filter page status=%d body missing error", rec.Code)
	}
	rec = get(t, h, http.MethodGet, "/?q=%3Cscript%3E", nil)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<script>") {
		t.Errorf("reflected query was not escaped")
	}
}

func TestBearerAuthAndMethods(t *testing.T) {
	const token = "s3cret-token"
	h := NewHandler(testCatalog(), "0.2.0", token)
	paths := []string{"/healthz", "/api/stats", "/api/entries", "/api/entries/agent:beta", "/"}
	for _, path := range paths {
		for _, hdr := range []map[string]string{
			nil,
			{"Authorization": "Bearer wrong"},
			{"Authorization": "Basic " + token},
			{"Authorization": "Bearer"},
			{"Authorization": "Bearer " + token + " extra"},
		} {
			rec := get(t, h, http.MethodGet, path, hdr)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s with %v status = %d, want 401", path, hdr, rec.Code)
			}
			if rec.Header().Get("WWW-Authenticate") == "" {
				t.Errorf("%s 401 missing WWW-Authenticate", path)
			}
		}
		for _, auth := range []string{"Bearer " + token, "bearer " + token} {
			rec := get(t, h, http.MethodGet, path, map[string]string{"Authorization": auth})
			if rec.Code != http.StatusOK {
				t.Errorf("%s with %q status = %d body=%s", path, auth, rec.Code, rec.Body.String())
			}
		}
	}

	// Read-only: non-GET/HEAD methods are rejected.
	open := NewHandler(testCatalog(), "0.2.0", "")
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		rec := get(t, open, method, "/api/entries", nil)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s status=%d allow=%q", method, rec.Code, rec.Header().Get("Allow"))
		}
	}
	if rec := get(t, open, http.MethodGet, "/nope", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown path status = %d", rec.Code)
	}
	if rec := get(t, open, http.MethodGet, "/api/other", nil); rec.Code != http.StatusNotFound {
		t.Errorf("unknown api path status = %d", rec.Code)
	}
}

func TestHandlerUsesImmutableSnapshot(t *testing.T) {
	c := testCatalog()
	h := NewHandler(c, "0.2.0", "")
	// Mutating the source catalog after handler creation must not affect served data.
	c.Agents = append(c.Agents, catalog.Agent{ID: "agent:gamma", Name: "gamma"})
	c.MCPServers[0].Name = "mutated"
	rec := get(t, h, http.MethodGet, "/api/entries", nil)
	all := decodeEntries(t, rec)
	if all.Counts.Agents != 2 || all.Counts.Total != 6 {
		t.Errorf("handler observed post-construction mutation: %+v", all.Counts)
	}
	rec = get(t, h, http.MethodGet, "/api/entries/mcp:https://mcp.example.test/mcp", nil)
	if strings.Contains(rec.Body.String(), "mutated") {
		t.Error("handler served mutated entry name")
	}
}

func TestNewHTTPServerTimeoutsAndServing(t *testing.T) {
	srv := NewHTTPServer("127.0.0.1:0", NewHandler(testCatalog(), "0.2.0", ""))
	if srv.ReadHeaderTimeout != ReadHeaderTimeout || srv.ReadTimeout != ReadTimeout ||
		srv.WriteTimeout != WriteTimeout || srv.IdleTimeout != IdleTimeout || srv.MaxHeaderBytes != MaxHeaderBytes {
		t.Errorf("timeouts not configured: %+v", srv)
	}
	if ReadHeaderTimeout <= 0 || ReadTimeout <= 0 || WriteTimeout <= 0 || IdleTimeout <= 0 {
		t.Error("timeouts must be positive")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	client := &http.Client{Timeout: 3 * time.Second}
	var resp *http.Response
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err = client.Get("http://" + ln.Addr().String() + "/healthz")
		if err == nil || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status": "ok"`) {
		t.Errorf("GET /healthz status=%d body=%s", resp.StatusCode, body)
	}
	if err := srv.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	select {
	case err := <-done:
		if err != nil && !strings.Contains(err.Error(), "closed") {
			t.Errorf("Serve returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("Serve did not return after Close")
	}
}

func TestNewHandlerNilAndEmptyCatalog(t *testing.T) {
	h := NewHandler(nil, "dev", "")
	rec := get(t, h, http.MethodGet, "/healthz", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"entries": 0`) {
		t.Errorf("nil catalog healthz = %d %s", rec.Code, rec.Body.String())
	}
	rec = get(t, h, http.MethodGet, "/api/entries", nil)
	all := decodeEntries(t, rec)
	if all.Counts.Total != 0 {
		t.Errorf("nil catalog entries = %+v", all.Counts)
	}
}
