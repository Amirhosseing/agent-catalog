package catalog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testMCPMap = `{
  "schema": "mcpmap.inventory/v1",
  "engagement": "ENG-1",
  "assets": [
    {"url": "https://mcp.example.test/mcp", "host": "mcp.example.test", "kind": "mcp", "state": "reachable",
     "mcp": {"server_name": "docs", "server_version": "1.2.3", "protocol_version": "2025-06-18", "unauthenticated": true,
             "tools": [{"name": "search_docs", "description": "Search", "read_only_hint": true},
                       {"name": "run_shell", "description": "Execute", "destructive_hint": true}]}},
    {"url": "https://agent.example.test/.well-known/agent-card.json", "host": "agent.example.test", "kind": "a2a", "state": "reachable",
     "a2a": {"name": "release-agent", "description": "Release helper", "skills": [
       {"id": "deploy", "name": "deploy", "description": "Deploy", "tags": ["release"], "examples": ["deploy v1"]},
       "rollback"
     ]}},
    {"url": "https://candidate.example.test/mcp", "host": "candidate.example.test", "kind": "mcp", "state": "candidate"}
  ]
}`

const testAIG = `{
  "schema": "agent-identity-graph/v1",
  "nodes": [
    {"id": "agent:platform", "type": "Agent", "name": "platform-agent", "provider": "mcp", "environment": "prod", "internet_exposed": true,
     "attributes": {"url": "https://agent.example.test/.well-known/agent-card.json"}},
    {"id": "mcp:docs", "type": "MCPServer", "name": "docs", "provider": "mcp", "environment": "prod",
     "attributes": {"url": "https://mcp.example.test/mcp"}},
    {"id": "tool:docs/search_docs", "type": "Tool", "name": "docs/search_docs"},
    {"id": "role:aws:admin", "type": "Role", "name": "admin"}
  ],
  "edges": [
    {"from": "agent:platform", "to": "mcp:docs", "type": "uses"},
    {"from": "mcp:docs", "to": "tool:docs/search_docs", "type": "exposes"}
  ]
}`

const testPreflight = `{
  "target": "/home/dev/release-agent",
  "agent": "claude-code",
  "mcp_servers": [
    {"name": "local-lint", "command": "npx", "args": ["-y", "lint-mcp"]}
  ],
  "skills": ["release-notes"],
  "findings": [
    {"rule_id": "mcp/remote-plain-http", "severity": "medium", "title": "Remote MCP over plain HTTP", "server": "local-lint"}
  ]
}`

func importAll(t *testing.T, c *Catalog, now string) MergeStats {
	t.Helper()
	var total MergeStats
	for _, item := range []struct{ kind, data string }{{"mcpmap", testMCPMap}, {"aig", testAIG}, {"agent-preflight", testPreflight}} {
		st, err := ImportBytes(c, []byte(item.data), item.kind, item.kind+".json", now)
		if err != nil {
			t.Fatalf("import %s: %v", item.kind, err)
		}
		total.add(&st)
	}
	return total
}

func TestImportMergeCrossLinkAndDeterminism(t *testing.T) {
	c := New()
	st := importAll(t, c, "2026-12-18T00:00:00Z")
	if st.MCPAdded != 3 || st.AgentsAdded != 2 || st.SkillsAdded != 3 {
		// mcpmap adds docs MCP + candidate MCP + release-agent A2A + 2 skills;
		// AIG merges into those; preflight adds local-lint + coding agent + skill.
		t.Fatalf("merge stats = %+v", st)
	}
	sum := c.Summary()
	if sum.Agents != 2 || sum.MCPServers != 3 || sum.Skills != 3 {
		t.Fatalf("summary = %+v", sum)
	}
	byMCP := map[string]MCPServer{}
	for _, m := range c.MCPServers {
		byMCP[m.ID] = m
	}
	docs := byMCP["mcp:https://mcp.example.test/mcp"]
	if docs.ServerName != "docs" || docs.ServerVersion != "1.2.3" || docs.Auth != "unauthenticated" || !docs.InternetExposed || len(docs.Tools) != 2 || docs.Provider != "mcp" || docs.Environment != "prod" {
		t.Errorf("docs MCP = %+v", docs)
	}
	if len(docs.Observations) != 2 || docs.Observations[0].Source != "aig" || docs.Observations[1].Source != "mcpmap" {
		t.Errorf("docs observations = %+v", docs.Observations)
	}
	byAgent := map[string]Agent{}
	for _, a := range c.Agents {
		byAgent[a.ID] = a
	}
	rel := byAgent["agent:https://agent.example.test/.well-known/agent-card.json"]
	if rel.Kind != "a2a" || !rel.InternetExposed || len(rel.MCPServers) != 1 || rel.MCPServers[0] != docs.ID || len(rel.Skills) != 2 {
		t.Errorf("release-agent = %+v", rel)
	}
	// AIG's platform-agent name fills in only if empty; MCPMap name stays.
	if rel.Provider != "mcpmap" || rel.Environment != "prod" {
		t.Errorf("release-agent primary fields = %+v", rel)
	}
	bySkill := map[string]Skill{}
	for _, s := range c.Skills {
		bySkill[s.ID] = s
	}
	deploy := bySkill["skill:release-agent/deploy"]
	if deploy.Name != "deploy" || deploy.Kind != "a2a" || deploy.AgentName != "release-agent" || len(deploy.Tags) != 1 || len(deploy.Examples) != 1 {
		t.Errorf("deploy skill = %+v", deploy)
	}
	if bySkill["skill:release-agent/rollback"].Description != "" {
		t.Errorf("rollback skill = %+v", bySkill["skill:release-agent/rollback"])
	}
	lint := byMCP["mcp:local-lint"]
	if lint.Transport != "stdio" || lint.Command != "npx" || len(lint.Args) != 2 || len(lint.Findings) != 1 || lint.Findings[0].RuleID != "mcp/remote-plain-http" {
		t.Errorf("local-lint = %+v", lint)
	}
	// candidate MCP was imported as not exposed.
	cand := byMCP["mcp:https://candidate.example.test/mcp"]
	if cand.ID == "" || cand.InternetExposed || cand.State != "candidate" {
		t.Errorf("candidate MCP = %+v", cand)
	}
	coding := byAgent["agent:release-agent"]
	if coding.Kind != "coding-agent" || coding.Harness != "claude-code" || len(coding.Skills) != 1 || len(coding.Findings) != 1 {
		t.Errorf("coding agent = %+v", coding)
	}

	// Deterministic deterministic marshal.
	b1, err := Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	c2 := New()
	importAll(t, c2, "2026-12-18T00:00:00Z")
	b2, _ := Marshal(c2)
	if string(b1) != string(b2) {
		t.Error("catalog marshal is not deterministic")
	}
	if err := c.Validate(); err != nil {
		t.Errorf("validate: %v", err)
	}

	// Idempotent re-import: same artifacts produce empty diff and no data loss.
	loaded, err := LoadBytes(b1)
	if err != nil {
		t.Fatal(err)
	}
	importAll(t, loaded, "2026-12-18T00:00:00Z")
	if d := DiffCatalogs(c, loaded); !d.Empty() {
		t.Errorf("re-import diff = %+v", d)
	}
}

func TestSearchAndFilters(t *testing.T) {
	c := New()
	importAll(t, c, "")
	if r := c.Search(Query{Kind: "mcp"}); len(r.Agents) != 0 || len(r.MCPServers) != 3 || len(r.Skills) != 0 {
		t.Errorf("kind=mcp result counts = %d/%d/%d", len(r.Agents), len(r.MCPServers), len(r.Skills))
	}
	if r := c.Search(Query{Kind: "mcp_server", Text: "search_docs"}); len(r.MCPServers) != 1 || r.MCPServers[0].ServerName != "docs" {
		t.Errorf("tool text search = %+v", r.MCPServers)
	}
	if r := c.Search(Query{Exposed: true}); len(r.Agents) != 1 || len(r.MCPServers) != 1 {
		t.Errorf("exposed result = %+v", r)
	}
	if r := c.Search(Query{Source: "aig"}); len(r.Agents) != 1 || len(r.MCPServers) != 1 {
		t.Errorf("source=aig result = %+v", r)
	}
	if r := c.Search(Query{Kind: "mcp", State: "candidate"}); len(r.MCPServers) != 1 {
		t.Errorf("state filter = %+v", r)
	}
	if r := c.Search(Query{Kind: "skill", Tag: "release"}); len(r.Skills) != 1 || r.Skills[0].Name != "deploy" {
		t.Errorf("skill tag filter = %+v", r.Skills)
	}
	if r := c.Search(Query{Kind: "mcp", Severity: "medium"}); len(r.MCPServers) != 1 || r.MCPServers[0].ID != "mcp:local-lint" {
		t.Errorf("severity filter = %+v", r.MCPServers)
	}
	if r := c.Search(Query{Owner: "release-agent"}); len(r.Agents) != 0 || len(r.Skills) != 3 {
		// Owner filter for agents checks agent.Owner (empty); skills check AgentName/Owner
		// (deploy, rollback from the A2A agent and release-notes from the coding agent).
		t.Errorf("owner filter = agents=%d skills=%d", len(r.Agents), len(r.Skills))
	}
	if r := c.Search(Query{Text: "no-such-thing"}); len(r.Agents)+len(r.MCPServers)+len(r.Skills) != 0 {
		t.Errorf("text miss = %+v", r)
	}
}

func TestPersistenceAndDiff(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.json")
	c := New()
	importAll(t, c, "2026-12-18T00:00:00Z")
	c.UpdatedAt = "2026-12-18T00:00:00Z"
	if err := Save(c, path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Agents) != 2 || loaded.UpdatedAt != "2026-12-18T00:00:00Z" {
		t.Errorf("loaded catalog = %d agents updated=%q", len(loaded.Agents), loaded.UpdatedAt)
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); !os.IsNotExist(err) {
		t.Errorf("missing load error = %v", err)
	}
	if cnew, err := LoadOrNew(filepath.Join(dir, "missing.json")); err != nil || len(cnew.Agents) != 0 {
		t.Errorf("LoadOrNew = %v, %d", err, len(cnew.Agents))
	}
	// Corrupt / wrong schema rejected.
	if err := os.WriteFile(path+".bad", []byte(`{"schema":"other"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path + ".bad"); err == nil {
		t.Error("wrong schema should fail")
	}
	if err := os.WriteFile(path+".bad", []byte(`{not json`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path + ".bad"); err == nil {
		t.Error("corrupt JSON should fail")
	}

	// Diff: remove an agent, change docs state, add a new asset.
	next := New()
	importAll(t, next, "2026-12-19T00:00:00Z")
	next.Agents = next.Agents[:len(next.Agents)-1]
	for i := range next.MCPServers {
		if next.MCPServers[i].ID == "mcp:https://mcp.example.test/mcp" {
			next.MCPServers[i].Tools = next.MCPServers[i].Tools[:1]
		}
	}
	d := DiffCatalogs(c, next)
	if len(d.AgentsRemoved) != 1 || len(d.MCPChanged) != 1 || len(d.MCPAdded)+len(d.MCPRemoved)+len(d.AgentsAdded) != 0 {
		t.Errorf("diff = %+v", d)
	}
	if d.Empty() || !strings.Contains(RenderDiffText(d), "agents removed") || !strings.Contains(RenderDiffMarkdown(d), "MCP servers changed") {
		t.Errorf("diff rendering = %q", RenderDiffText(d))
	}
}

func TestImportErrorsAutoDetectAndRender(t *testing.T) {
	if DetectKind([]byte(testMCPMap)) != "mcpmap" || DetectKind([]byte(testAIG)) != "aig" || DetectKind([]byte(testPreflight)) != "agent-preflight" || DetectKind([]byte(`{"schema":"agent-catalog/v1"}`)) != "catalog" {
		t.Error("auto-detection mismatch")
	}
	if DetectKind([]byte(`[1,2]`)) != "" {
		t.Error("array is not a supported artifact kind")
	}
	c := New()
	if _, err := ImportBytes(c, []byte(`{"schema":"wrong"}`), "mcpmap", "x", ""); err == nil {
		t.Error("wrong mcpmap schema should fail")
	}
	if _, err := ImportBytes(c, []byte(`{not json`), "aig", "x", ""); err == nil {
		t.Error("bad aig JSON should fail")
	}
	if _, err := ImportBytes(c, []byte(`{"schema":"agent-identity-graph/v1"}`), "aig", "x", ""); err != nil {
		t.Errorf("empty AIG snapshot should be accepted: %v", err)
	}
	if _, err := ImportBytes(c, []byte(`{}`), "unknown", "x", ""); err == nil {
		t.Error("unknown kind should fail")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpmap.json")
	if err := os.WriteFile(path, []byte(testMCPMap), 0o644); err != nil {
		t.Fatal(err)
	}
	kind, st, err := ImportFile(c, path, "", "2026-12-18T00:00:00Z")
	if err != nil || kind != "mcpmap" || st.SourcesRecorded != 1 {
		t.Fatalf("ImportFile = %q %+v %v", kind, st, err)
	}
	// Same source again is de-duplicated.
	_, st2, err := ImportFile(c, path, "", "2026-12-18T00:00:00Z")
	if err != nil || st2.SourcesRecorded != 0 {
		t.Errorf("duplicate source recorded: %+v %v", st2, err)
	}
	if _, _, err := ImportFile(c, filepath.Join(dir, "missing.json"), "", ""); err == nil {
		t.Error("missing import file should fail")
	}
	js, err := RenderJSON(c)
	if err != nil || !strings.Contains(js, `"schema": "agent-catalog/v1"`) {
		t.Errorf("RenderJSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Errorf("invalid rendered JSON: %v", err)
	}
	res := c.Search(Query{})
	for _, out := range []string{RenderQueryText(res), RenderQueryMarkdown(res), RenderCSV(c)} {
		if out == "" {
			t.Error("empty render")
		}
	}
	if !strings.HasPrefix(RenderCSV(c), "kind,id,name,source,owner,environment,url,transport,state,auth,exposed,tools,skills,findings\n") {
		t.Error("CSV header wrong")
	}
	if !strings.Contains(RenderQueryText(QueryResult{}), "no matching catalog entries") {
		t.Error("empty query text wrong")
	}
	// Observations/sources/Findings helpers.
	if !hasSource("mcpmap", nil, "mcpmap") || hasSource("", nil, "aig") {
		t.Error("hasSource logic wrong")
	}
	if !hasFindingSeverity([]FindingRef{{Severity: "high"}}, "high") || hasFindingSeverity(nil, "high") {
		t.Error("hasFindingSeverity logic wrong")
	}
	if got := SortedFindingRules([]FindingRef{{Source: "a", RuleID: "r2"}, {Source: "a", RuleID: "r1"}, {Source: "a", RuleID: "r1"}}); len(got) != 2 || got[0] != "a:r1" {
		t.Errorf("SortedFindingRules = %v", got)
	}
}
