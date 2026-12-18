// Package selftest implements `agent-catalog doctor`: an offline self-test
// that imports synthetic MCPMap inventory, AIG snapshot and agent-preflight
// report fixtures into a temporary catalog and checks the expected results.
package selftest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Amirhosseing/agent-catalog/internal/catalog"
)

const (
	mcpmapFixture = `{
  "schema": "mcpmap.inventory/v1",
  "engagement": "DOCTOR-2026",
  "assets": [
    {"url": "https://mcp.example.test/mcp", "host": "mcp.example.test", "kind": "mcp", "state": "reachable",
     "mcp": {"server_name": "docs", "server_version": "1.2.3", "unauthenticated": true,
             "tools": [{"name": "search_docs", "description": "Search docs", "read_only_hint": true},
                       {"name": "run_shell", "description": "Execute", "destructive_hint": true}]}},
    {"url": "https://agent.example.test/.well-known/agent-card.json", "host": "agent.example.test", "kind": "a2a", "state": "reachable",
     "a2a": {"name": "release-agent", "description": "Release helper", "skills": [
        {"id": "deploy", "name": "deploy", "description": "Deploy a release", "tags": ["release"]}
     ]}}
  ]
}`
	aigFixture = `{
  "schema": "agent-identity-graph/v1",
  "nodes": [
    {"id": "agent:platform", "type": "Agent", "name": "platform-agent", "provider": "mcp", "environment": "prod", "internet_exposed": true,
     "attributes": {"url": "https://agent.example.test/.well-known/agent-card.json"}},
    {"id": "mcp:docs", "type": "MCPServer", "name": "docs", "provider": "mcp", "environment": "prod",
     "attributes": {"url": "https://mcp.example.test/mcp"}},
    {"id": "tool:docs/search_docs", "type": "Tool", "name": "docs/search_docs"}
  ],
  "edges": [
    {"from": "agent:platform", "to": "mcp:docs", "type": "uses"},
    {"from": "mcp:docs", "to": "tool:docs/search_docs", "type": "exposes"}
  ]
}`
	preflightFixture = `{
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
)

// Result is the outcome of the self-test.
type Result struct {
	OK     bool
	Output string
}

// Run executes the offline catalog self-test.
func Run(version string) (Result, error) {
	dir, err := os.MkdirTemp("", "agent-catalog-doctor-*")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(dir)

	files := map[string]string{
		"mcpmap-inventory.json":       mcpmapFixture,
		"aig-snapshot.json":           aigFixture,
		"agent-preflight-report.json": preflightFixture,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			return Result{}, err
		}
	}
	names := []string{"mcpmap-inventory.json", "aig-snapshot.json", "agent-preflight-report.json"}
	c := catalog.New()
	for _, name := range names {
		if _, _, err := catalog.ImportFile(c, filepath.Join(dir, name), "", "2026-12-18T00:00:00Z"); err != nil {
			return Result{}, fmt.Errorf("import %s: %w", name, err)
		}
	}
	cats := catalog.New()
	for _, name := range names {
		if _, _, err := catalog.ImportFile(cats, filepath.Join(dir, name), "", "2026-12-18T00:00:00Z"); err != nil {
			return Result{}, err
		}
	}
	sum := c.Summary()
	var lines []string
	lines = append(lines, fmt.Sprintf("Agent Catalog doctor (version %s)", version))
	lines = append(lines, "mode: offline synthetic fixtures in a temp directory; no network access")
	lines = append(lines, fmt.Sprintf("imported 3 sources: mcpmap inventory, AIG snapshot, agent-preflight report"))
	lines = append(lines, fmt.Sprintf("agents=%d mcp_servers=%d skills=%d findings=%d exposed=%d",
		sum.Agents, sum.MCPServers, sum.Skills, sum.Findings, sum.InternetExposed))
	lines = append(lines, fmt.Sprintf("by source: agents=%v mcp_servers=%v skills=%v", sortedMap(sum.AgentsBySource), sortedMap(sum.MCPBySource), sortedMap(sum.SkillsBySource)))

	ok := true
	check := func(cond bool, msg string) {
		if cond {
			lines = append(lines, "  PASS  "+msg)
		} else {
			ok = false
			lines = append(lines, "  FAIL  "+msg)
		}
	}
	countsLine := lines[3]
	bySourceLine := lines[4]
	lines = lines[:3]
	check(sum.Agents == 2, "agent count = 2 (release-agent from MCPMap cross-linked with AIG platform-agent, local coding-agent)")
	check(sum.MCPServers == 2, "mcp server count = 2 (external docs endpoint cross-linked with AIG node, local-lint from preflight)")
	check(sum.Skills == 2, "skill count = 2 (deploy from A2A agent card, release-notes from preflight)")

	byID := map[string]catalog.MCPServer{}
	for _, m := range c.MCPServers {
		byID[m.ID] = m
	}
	docs := byID["mcp:https://mcp.example.test/mcp"]
	check(docs.ID != "" && docs.InternetExposed && docs.ServerName == "docs" && docs.Auth == "unauthenticated" && len(docs.Tools) == 2,
		"external docs MCP merged across MCPMap + AIG: exposed, server_name=docs, 2 tools")
	check(hasObservation(docs.Observations, "mcpmap") && hasObservation(docs.Observations, "aig"), "docs MCP retains mcpmap and aig observations")
	lint := byID["mcp:local-lint"]
	check(lint.ID != "" && lint.Transport == "stdio" && lint.Command == "npx" && len(lint.Findings) == 1 && lint.Findings[0].RuleID == "mcp/remote-plain-http",
		"local-lint MCP from agent-preflight: stdio, npx, 1 finding")
	check(len(docs.Findings) == 0, "docs MCP has no findings from these fixtures")

	agentByID := map[string]catalog.Agent{}
	for _, a := range c.Agents {
		agentByID[a.ID] = a
	}
	rel := agentByID["agent:https://agent.example.test/.well-known/agent-card.json"]
	check(rel.ID != "" && rel.InternetExposed && len(rel.Skills) == 1 && len(rel.MCPServers) >= 1, "A2A release-agent merged across MCPMap + AIG: exposed, 1 skill, uses docs MCP")
	check(rel.FirstSeen <= rel.LastSeen, "first_seen <= last_seen")
	local := agentByID["agent:release-agent"]
	check(local.ID != "" && local.Kind == "coding-agent" && len(local.Skills) == 1 && len(local.Findings) == 1, "coding-agent release-agent from agent-preflight: 1 skill, 1 finding")

	q := c.Search(catalog.Query{Text: "docs"})
	check(len(q.MCPServers) == 1 && q.MCPServers[0].ID == docs.ID, "search text 'docs' finds the MCP server")
	exposed := c.Search(catalog.Query{Exposed: true})
	check(len(exposed.MCPServers) == 1 && len(exposed.Agents) == 1, "exposed filter returns 1 MCP server and 1 agent")
	skillQ := c.Search(catalog.Query{Kind: "skill", Text: "deploy"})
	check(len(skillQ.Skills) == 1 && skillQ.Skills[0].AgentName == "release-agent", "skill search 'deploy' finds release-agent's deploy skill")

	// Deterministic output: a second import into a fresh catalog is identical.
	b1, err := catalog.Marshal(c)
	if err != nil {
		return Result{}, err
	}
	b2, err := catalog.Marshal(cats)
	if err != nil {
		return Result{}, err
	}
	check(string(b1) == string(b2), "deterministic catalog JSON across runs")
	// Idempotent re-import: importing the same files again yields no diff.
	sigBefore, _ := catalog.Marshal(c)
	before, err := catalog.LoadBytes(sigBefore)
	if err != nil {
		return Result{}, err
	}
	for _, name := range names {
		if _, _, err := catalog.ImportFile(before, filepath.Join(dir, name), "", "2026-12-18T00:00:00Z"); err != nil {
			return Result{}, err
		}
	}
	before.Normalize()
	check(catalog.DiffCatalogs(c, before).Empty(), "re-importing the same artifacts produces an empty diff")

	status := "OK"
	if !ok {
		status = "FAILED"
	}
	lines = append(lines, countsLine, bySourceLine, "status: "+status)
	return Result{OK: ok, Output: strings.Join(lines, "\n") + "\n"}, nil
}

func sortedMap(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return "{" + strings.Join(parts, " ") + "}"
}

func hasObservation(obs []catalog.Observation, source string) bool {
	for _, o := range obs {
		if o.Source == source {
			return true
		}
	}
	return false
}

var _ = json.Marshal
