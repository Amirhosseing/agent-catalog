package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testAgentIR = `{
  "schema": "agentir.case/v1",
  "created_at": "2026-12-18T00:00:00Z",
  "source_root": "/home/dev",
  "tool": "agentir",
  "files": [
    {"id": "EV-0001", "original_path": "/home/dev/.claude/settings.json", "evidence_path": "home/.claude/settings.json", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "size": 10, "harness": "claude", "category": "settings", "collected_at": "2026-12-18T00:00:00Z"},
    {"id": "EV-0002", "original_path": "/home/dev/.claude/session.jsonl", "evidence_path": "home/.claude/session.jsonl", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "size": 20, "harness": "claude", "category": "session", "collected_at": "2026-12-18T01:00:00Z"},
    {"id": "EV-0003", "original_path": "/home/dev/.codex/history.jsonl", "evidence_path": "home/.codex/history.jsonl", "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "size": 30, "harness": "codex", "category": "session", "collected_at": "2026-12-18T02:00:00Z"},
    {"id": "EV-0004", "original_path": "/home/dev/other.bin", "evidence_path": "home/other.bin", "sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "size": 40, "harness": "", "category": "custom", "collected_at": "2026-12-18T03:00:00Z"}
  ]
}`

func TestAnnotateAndAttestationFilters(t *testing.T) {
	c := New()
	importAll(t, c, "2026-12-18T00:00:00Z")
	docsID := "mcp:https://mcp.example.test/mcp"
	lintID := "mcp:local-lint"
	agentID := "agent:release-agent"
	skillID := "skill:release-agent/deploy"
	fixed := "2026-12-20T00:00:00Z"

	// Annotate one entry of each kind; note the MCP docs entry already has no owner.
	n, err := c.Annotate([]string{docsID}, Annotation{Owner: "platform-sec", Expires: "2026-12-31", Note: "annual review", Now: fixed})
	if err != nil || n != 1 {
		t.Fatalf("Annotate docs = %d, %v", n, err)
	}
	if _, err := c.Annotate([]string{lintID, agentID, skillID}, Annotation{Expires: "2026-01-15", Now: fixed}); err != nil {
		t.Fatalf("Annotate multiple: %v", err)
	}
	if c.UpdatedAt != fixed {
		t.Errorf("UpdatedAt = %q", c.UpdatedAt)
	}
	var docs MCPServer
	for _, m := range c.MCPServers {
		if m.ID == docsID {
			docs = m
		}
	}
	if docs.Owner != "platform-sec" || docs.Attestation == nil || docs.Attestation.Owner != "platform-sec" ||
		docs.Attestation.Expires != "2026-12-31" || docs.Attestation.Note != "annual review" || docs.Attestation.UpdatedAt != fixed {
		t.Errorf("docs annotation = owner=%q att=%+v", docs.Owner, docs.Attestation)
	}
	for _, a := range c.Agents {
		if a.ID == agentID && (a.Attestation == nil || a.Attestation.Expires != "2026-01-15") {
			t.Errorf("agent annotation = %+v", a.Attestation)
		}
	}
	for _, s := range c.Skills {
		if s.ID == skillID && (s.Attestation == nil || s.Attestation.Expires != "2026-01-15") {
			t.Errorf("skill annotation = %+v", s.Attestation)
		}
	}

	// Expiry boundary semantics: valid through the expiry date (UTC).
	onExpiry := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	afterExpiry := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if IsExpired(docs.Attestation, onExpiry) {
		t.Error("attestation should still be valid on its expiry date")
	}
	if !IsExpired(docs.Attestation, afterExpiry) {
		t.Error("attestation should be expired the day after its expiry date")
	}
	if ExpiryStatus(nil, onExpiry) != "none" || ExpiryStatus(&Attestation{Owner: "x"}, onExpiry) != "none" || ExpiryStatus(docs.Attestation, onExpiry) != "valid" {
		t.Error("ExpiryStatus classification wrong")
	}

	// Owner filter now matches the annotated MCP server and the owner is also on the entry.
	if r := c.Search(Query{Owner: "platform-sec"}); len(r.MCPServers) != 1 || r.MCPServers[0].ID != docsID {
		t.Errorf("owner filter = %+v", r.MCPServers)
	}
	// Expired filter: at 2026-12-22 only the three 2026-01-15 attestations are expired.
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	r := c.Search(Query{Expired: true, Now: at})
	if len(r.Agents) != 1 || len(r.MCPServers) != 1 || len(r.Skills) != 1 || r.MCPServers[0].ID != lintID || r.Agents[0].ID != agentID || r.Skills[0].ID != skillID {
		t.Errorf("expired filter = agents=%d mcp=%d skills=%d", len(r.Agents), len(r.MCPServers), len(r.Skills))
	}
	// At 2026-12-31 the 2026-01-15 entries are expired but docs is still valid.
	r = c.Search(Query{Expired: true, Now: onExpiry})
	if len(r.MCPServers) != 1 || r.MCPServers[0].ID != lintID {
		t.Errorf("expired on 2026-12-31 = %+v", r.MCPServers)
	}
	// After all expiries everything annotated is expired (4 entries total).
	r = c.Search(Query{Expired: true, Now: afterExpiry})
	if len(r.Agents)+len(r.MCPServers)+len(r.Skills) != 4 {
		t.Errorf("expired after all = %d entries", len(r.Agents)+len(r.MCPServers)+len(r.Skills))
	}
	// Expiring-before is inclusive of the date and includes already-expired entries.
	r = c.Search(Query{ExpiresBefore: "2026-12-31", Now: at})
	if len(r.Agents)+len(r.MCPServers)+len(r.Skills) != 4 {
		t.Errorf("expiring-before 2026-12-31 = %d entries, want 4", len(r.Agents)+len(r.MCPServers)+len(r.Skills))
	}
	r = c.Search(Query{ExpiresBefore: "2026-12-30", Now: at})
	if len(r.Agents) != 1 || len(r.MCPServers) != 1 || len(r.Skills) != 1 {
		t.Errorf("expiring-before 2026-12-30 = %d/%d/%d, want 1/1/1", len(r.Agents), len(r.MCPServers), len(r.Skills))
	}
	// Kind + expired combined.
	r = c.Search(Query{Kind: "mcp", Expired: true, Now: at})
	if len(r.MCPServers) != 1 || r.MCPServers[0].ID != lintID || len(r.Agents)+len(r.Skills) != 0 {
		t.Errorf("kind+expired = %+v", r)
	}
	// Invalid ExpiresBefore matches nothing.
	if r := c.Search(Query{ExpiresBefore: "not-a-date"}); len(r.Agents)+len(r.MCPServers)+len(r.Skills) != 0 {
		t.Error("invalid ExpiresBefore should match nothing")
	}
	// Entries without attestation never match expiry filters.
	r = c.Search(Query{Expired: true, ExpiresBefore: "9999-12-31", Now: afterExpiry})
	if len(r.Agents)+len(r.MCPServers)+len(r.Skills) != 4 {
		t.Errorf("attestation filters matched entries without expiry: %d", len(r.Agents)+len(r.MCPServers)+len(r.Skills))
	}

	// Summary counts attested and expired (expired is evaluated against the real clock).
	sum := c.Summary()
	wantExpired := 0
	for _, m := range c.MCPServers {
		if IsExpired(m.Attestation, time.Now()) {
			wantExpired++
		}
	}
	for _, a := range c.Agents {
		if IsExpired(a.Attestation, time.Now()) {
			wantExpired++
		}
	}
	for _, s := range c.Skills {
		if IsExpired(s.Attestation, time.Now()) {
			wantExpired++
		}
	}
	if sum.Attested != 4 || sum.Expired != wantExpired || wantExpired < 3 {
		t.Errorf("summary attested=%d expired=%d, want 4/%d (>=3)", sum.Attested, sum.Expired, wantExpired)
	}

	// Rendering includes ownership and expiry markers.
	text := RenderQueryText(c.Search(Query{Expired: true, Now: afterExpiry}))
	for _, want := range []string{"owner=platform-sec", "expires=2026-12-31", "EXPIRED"} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered text missing %q:\n%s", want, text)
		}
	}
}

func TestAnnotateUpdateClearAndValidation(t *testing.T) {
	c := New()
	importAll(t, c, "2026-12-18T00:00:00Z")
	docsID := "mcp:https://mcp.example.test/mcp"
	// First annotation.
	if _, err := c.Annotate([]string{docsID}, Annotation{Owner: "team-a", Expires: "2026-12-31", Note: "first", Now: "2026-12-20T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	// Second annotation only changes expiry and note; owner/attestation owner persist.
	if _, err := c.Annotate([]string{docsID}, Annotation{Expires: "2027-06-30", Note: "extended", Now: "2026-12-21T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	var docs MCPServer
	for _, m := range c.MCPServers {
		if m.ID == docsID {
			docs = m
		}
	}
	if docs.Owner != "team-a" || docs.Attestation == nil || docs.Attestation.Owner != "team-a" ||
		docs.Attestation.Expires != "2027-06-30" || docs.Attestation.Note != "extended" || docs.Attestation.UpdatedAt != "2026-12-21T00:00:00Z" {
		t.Errorf("updated annotation = owner=%q att=%+v", docs.Owner, docs.Attestation)
	}
	// Clear expiry only: attestation remains with owner/note but no expiry.
	if _, err := c.Annotate([]string{docsID}, Annotation{ClearExpiry: true, Now: "2026-12-22T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	for _, m := range c.MCPServers {
		if m.ID == docsID {
			docs = m
		}
	}
	if docs.Attestation == nil || docs.Attestation.Expires != "" || docs.Attestation.Owner != "team-a" || docs.Owner != "team-a" {
		t.Errorf("clear-expiry annotation = owner=%q att=%+v", docs.Owner, docs.Attestation)
	}
	if r := c.Search(Query{Owner: "team-a"}); len(r.MCPServers) != 1 {
		t.Errorf("owner should persist after clearing expiry")
	}
	// Clear removes the attestation but keeps the entry owner set by annotate.
	if _, err := c.Annotate([]string{docsID}, Annotation{Clear: true, Now: "2026-12-22T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	for _, m := range c.MCPServers {
		if m.ID == docsID {
			docs = m
		}
	}
	if docs.Attestation != nil || docs.Owner != "team-a" {
		t.Errorf("clear annotation = owner=%q att=%+v", docs.Owner, docs.Attestation)
	}

	// Validation errors leave the catalog untouched.
	before, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	bad := []struct {
		name string
		ids  []string
		ann  Annotation
		want string
	}{
		{"empty annotation", []string{docsID}, Annotation{}, "nothing to annotate"},
		{"no ids", nil, Annotation{Owner: "x"}, "at least one"},
		{"bad expires", []string{docsID}, Annotation{Expires: "2026/12/31"}, "invalid --expires"},
		{"bad now", []string{docsID}, Annotation{Owner: "x", Now: "yesterday"}, "invalid --now"},
		{"clear combined", []string{docsID}, Annotation{Clear: true, Owner: "x"}, "--clear cannot be combined"},
		{"clear expiry combined", []string{docsID}, Annotation{ClearExpiry: true, Expires: "2027-01-01"}, "cannot be combined"},
		{"unknown id", []string{"mcp:missing"}, Annotation{Owner: "x"}, "not found"},
		{"empty id", []string{""}, Annotation{Owner: "x"}, "empty catalog entry ID"},
		{"atomic multiple ids", []string{docsID, "mcp:missing"}, Annotation{Owner: "x"}, "not found"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.Annotate(tc.ids, tc.ann); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want substring %q", err, tc.want)
			}
			after, _ := Marshal(c)
			if string(after) != string(before) {
				t.Error("catalog changed after failed annotate")
			}
		})
	}
	// Annotation with all-empty resulting fields removes the attestation.
	if _, err := c.Annotate([]string{docsID}, Annotation{Note: "temporary", Now: "2026-12-22T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Annotate([]string{docsID}, Annotation{Clear: true, Now: "2026-12-22T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDate("2026-12-31"); err != nil {
		t.Errorf("ValidateDate valid: %v", err)
	}
	for _, d := range []string{"", "2026-1-1", "2026-13-01", "2026-02-30", "tomorrow"} {
		if err := ValidateDate(d); err == nil {
			t.Errorf("ValidateDate(%q) should fail", d)
		}
	}
}

func TestAttestationPersistenceDiffAndReimport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.json")
	c := New()
	importAll(t, c, "2026-12-18T00:00:00Z")
	docsID := "mcp:https://mcp.example.test/mcp"
	if _, err := c.Annotate([]string{docsID}, Annotation{Owner: "platform-sec", Expires: "2026-12-31", Now: "2026-12-20T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := Save(c, path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range loaded.MCPServers {
		if m.ID == docsID && m.Attestation != nil && m.Attestation.Expires == "2026-12-31" && m.Attestation.Owner == "platform-sec" && m.Owner == "platform-sec" {
			found = true
		}
	}
	if !found {
		t.Error("attestation did not survive Save/Load")
	}
	// Re-importing sources must not overwrite or drop annotations.
	for _, item := range []struct{ kind, data string }{{"mcpmap", testMCPMap}, {"aig", testAIG}, {"agent-preflight", testPreflight}} {
		if _, err := ImportBytes(loaded, []byte(item.data), item.kind, item.kind+".json", "2026-12-21T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range loaded.MCPServers {
		if m.ID == docsID && (m.Owner != "platform-sec" || m.Attestation == nil || m.Attestation.Expires != "2026-12-31") {
			t.Errorf("re-import lost annotation: owner=%q att=%+v", m.Owner, m.Attestation)
		}
	}
	// Diff detects annotation changes.
	plain := New()
	importAll(t, plain, "2026-12-18T00:00:00Z")
	d := DiffCatalogs(plain, loaded)
	if len(d.MCPChanged) != 1 || d.MCPChanged[0] != docsID {
		t.Errorf("diff after annotate = %+v", d)
	}
	// Unknown fields are still rejected (strict schema).
	raw, _ := os.ReadFile(path)
	bad := strings.Replace(string(raw), `"schema": "agent-catalog/v1"`, `"schema": "agent-catalog/v1", "bogus": 1`, 1)
	if _, err := LoadBytes([]byte(bad)); err == nil {
		t.Error("unknown top-level field should still be rejected")
	}
}

func TestAgentIRImport(t *testing.T) {
	if DetectKind([]byte(testAgentIR)) != "agentir" {
		t.Fatal("AgentIR manifest not detected")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(path, []byte(testAgentIR), 0o644); err != nil {
		t.Fatal(err)
	}
	c := New()
	kind, st, err := ImportFile(c, path, "", "2026-12-18T00:00:00Z")
	if err != nil || kind != "agentir" || st.AgentsAdded != 2 || st.SourcesRecorded != 1 {
		t.Fatalf("ImportFile = %q %+v %v", kind, st, err)
	}
	if len(c.Agents) != 2 {
		t.Fatalf("agents = %d, want 2", len(c.Agents))
	}
	byID := map[string]Agent{}
	for _, a := range c.Agents {
		byID[a.ID] = a
	}
	claude, ok := byID["agent:agentir/claude"]
	if !ok {
		t.Fatalf("missing claude agent: %+v", c.Agents)
	}
	if claude.Name != "claude (agentir)" || claude.Kind != "coding-agent" || claude.Harness != "claude" || claude.Source != "agentir" {
		t.Errorf("claude agent = %+v", claude)
	}
	if claude.Attributes["agentir_artifacts"] != 2 || claude.Attributes["agentir_tool"] != "agentir" || claude.Attributes["agentir_case_created_at"] != "2026-12-18T00:00:00Z" {
		t.Errorf("claude attributes = %+v", claude.Attributes)
	}
	cats, _ := claude.Attributes["agentir_categories"].([]string)
	if len(cats) != 2 || cats[0] != "session" || cats[1] != "settings" {
		t.Errorf("claude categories = %v", claude.Attributes["agentir_categories"])
	}
	if claude.FirstSeen != "2026-12-18T00:00:00Z" || claude.LastSeen != "2026-12-18T01:00:00Z" {
		t.Errorf("claude first/last = %q/%q", claude.FirstSeen, claude.LastSeen)
	}
	if len(claude.Observations) != 1 || claude.Observations[0].Source != "agentir" || claude.Observations[0].Ref != "manifest.json" {
		t.Errorf("claude observations = %+v", claude.Observations)
	}
	codex := byID["agent:agentir/codex"]
	if codex.Harness != "codex" || codex.Attributes["agentir_artifacts"] != 1 {
		t.Errorf("codex agent = %+v", codex)
	}
	if len(c.Sources) != 1 || c.Sources[0].Kind != "agentir" {
		t.Errorf("sources = %+v", c.Sources)
	}
	if q := c.Search(Query{Source: "agentir"}); len(q.Agents) != 2 {
		t.Errorf("source=agentir filter = %+v", q.Agents)
	}
	if q := c.Search(Query{Text: "codex"}); len(q.Agents) != 1 || q.Agents[0].ID != "agent:agentir/codex" {
		t.Errorf("text search = %+v", q.Agents)
	}

	// Re-import is idempotent: no new agents, empty diff.
	before, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadBytes(before)
	if err != nil {
		t.Fatal(err)
	}
	_, st2, err := ImportFile(loaded, path, "agentir", "2026-12-19T00:00:00Z")
	if err != nil || st2.AgentsAdded != 0 || st2.SourcesRecorded != 0 {
		t.Errorf("re-import stats = %+v err=%v", st2, err)
	}
	if d := DiffCatalogs(c, loaded); !d.Empty() {
		t.Errorf("re-import diff = %+v", d)
	}

	// Second manifest for the same harness merges observations.
	second := strings.Replace(testAgentIR, "2026-12-18T00:00:00Z", "2026-12-20T00:00:00Z", 1)
	second = strings.Replace(second, "EV-0003", "EV-0103", 1)
	second = strings.Replace(second, "EV-0004", "EV-0104", 1)
	second = strings.Replace(second, "EV-0001", "EV-0101", 1)
	second = strings.Replace(second, "EV-0002", "EV-0102", 1)
	st3, err := ImportBytes(c, []byte(second), "agentir", "manifest-2.json", "2026-12-20T00:00:00Z")
	if err != nil || st3.AgentsAdded != 0 {
		t.Fatalf("second manifest = %+v, %v", st3, err)
	}
	for _, a := range c.Agents {
		if a.ID == "agent:agentir/claude" && len(a.Observations) != 2 {
			t.Errorf("claude observations after merge = %+v", a.Observations)
		}
	}

	// Error paths.
	bad := []struct {
		name string
		data string
		want string
	}{
		{"bad json", `{not json`, "parse AgentIR manifest"},
		{"wrong schema", `{"schema":"agentir.case/v2","files":[{"id":"EV-1"}]}`, "unsupported AgentIR manifest schema"},
		{"no files", `{"schema":"agentir.case/v1","files":[]}`, "no files"},
		{"empty id", `{"schema":"agentir.case/v1","files":[{"id":"","harness":"claude"}]}`, "empty id"},
		{"duplicate id", `{"schema":"agentir.case/v1","files":[{"id":"EV-1"},{"id":"EV-1"}]}`, "duplicate file id"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			cc := New()
			if _, err := ImportBytes(cc, []byte(tc.data), "agentir", "m.json", ""); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want %q", err, tc.want)
			}
			if len(cc.Agents) != 0 {
				t.Errorf("failed import mutated catalog: %+v", cc.Agents)
			}
		})
	}
	// Manifest with only harness-less files is valid and adds no agents.
	cc := New()
	st4, err := ImportBytes(cc, []byte(`{"schema":"agentir.case/v1","files":[{"id":"EV-1","category":"custom"}]}`), "agentir", "m.json", "2026-12-18T00:00:00Z")
	if err != nil || st4.AgentsAdded != 0 || len(cc.Agents) != 0 {
		t.Errorf("harness-less manifest = %+v %v agents=%d", st4, err, len(cc.Agents))
	}
}
