package catalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DetectKind guesses the import format from JSON content.
func DetectKind(data []byte) string {
	trimmed := bytes.TrimSpace(data)
	var probe map[string]any
	if json.Unmarshal(trimmed, &probe) != nil {
		return ""
	}
	if s, _ := probe["schema"].(string); s != "" {
		switch {
		case s == "mcpmap.inventory/v1":
			return "mcpmap"
		case s == "agent-identity-graph/v1" || s == "agent-identity-graph.snapshot/v1":
			return "aig"
		case strings.HasPrefix(s, "agent-preflight"):
			return "agent-preflight"
		case s == "agentir.case/v1":
			return "agentir"
		case s == Schema:
			return "catalog"
		}
	}
	// CycloneDX BOMs (AI-BOMs and SBOMs) carry bomFormat "CycloneDX" and no
	// "schema" property. Any specVersion is detected so the importer can
	// report a precise unsupported-version error.
	if f, _ := probe["bomFormat"].(string); f == "CycloneDX" {
		return "cyclonedx"
	}
	// Agent-preflight JSON reports commonly have findings/checks + target but no schema.
	if _, hasFindings := probe["findings"]; hasFindings {
		if _, hasTarget := probe["target"]; hasTarget {
			return "agent-preflight"
		}
	}
	return ""
}

// ImportFile imports an artifact into the catalog. kind may be "" for auto.
func ImportFile(c *Catalog, path, kind, now string) (string, MergeStats, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", MergeStats{}, err
	}
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "" || k == "auto" {
		k = DetectKind(data)
	}
	if k == "" {
		return "", MergeStats{}, fmt.Errorf("could not detect artifact kind for %s (use --kind mcpmap|aig|agent-preflight)", path)
	}
	stats, err := ImportBytes(c, data, k, path, now)
	if err != nil {
		return k, MergeStats{}, err
	}
	sum := sha256.Sum256(data)
	if c.AddSource(SourceRecord{Kind: k, Path: filepath.ToSlash(path), ImportedAt: now, SHA256: hex.EncodeToString(sum[:])}) {
		stats.SourcesRecorded++
	}
	if now != "" {
		c.UpdatedAt = now
		c.GeneratedAt = firstNonEmpty(c.GeneratedAt, now)
	}
	c.Normalize()
	return k, stats, nil
}

// ImportBytes imports raw artifact bytes. path is provenance metadata only.
func ImportBytes(c *Catalog, data []byte, kind, path, now string) (MergeStats, error) {
	var st MergeStats
	var err error
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "mcpmap":
		st, err = importMCPMap(c, data, path, now)
	case "aig":
		st, err = importAIG(c, data, path, now)
	case "agent-preflight", "preflight", "agentpreflight":
		st, err = importAgentPreflight(c, data, path, now)
	case "agentir", "agentir-case", "agentir-manifest":
		st, err = importAgentIR(c, data, path, now)
	case "cyclonedx", "cdx", "ai-bom", "aibom", "bom":
		st, err = importCycloneDX(c, data, path, now)
	default:
		return st, fmt.Errorf("unknown import kind %q (want mcpmap, aig, agent-preflight, agentir, cyclonedx or catalog)", kind)
	}
	if err != nil {
		return st, err
	}
	c.Normalize()
	return st, nil
}

// ---------- MCPMap ----------

type mcpmapAsset struct {
	URL        string `json:"url"`
	Host       string `json:"host"`
	Scheme     string `json:"scheme"`
	Path       string `json:"path"`
	Kind       string `json:"kind"`
	State      string `json:"state"`
	Source     string `json:"source"`
	ObservedAt string `json:"observed_at"`
	Server     string `json:"server"`
	MCP        *struct {
		ServerName      string   `json:"server_name"`
		ServerVersion   string   `json:"server_version"`
		ProtocolVersion string   `json:"protocol_version"`
		Capabilities    []string `json:"capabilities"`
		AuthRequired    bool     `json:"auth_required"`
		Unauthenticated bool     `json:"unauthenticated"`
		AuthSchemes     []string `json:"auth_schemes"`
		Tools           []struct {
			Name            string `json:"name"`
			Description     string `json:"description"`
			ReadOnlyHint    *bool  `json:"read_only_hint"`
			DestructiveHint *bool  `json:"destructive_hint"`
		} `json:"tools"`
	} `json:"mcp"`
	A2A *struct {
		Name                 string   `json:"name"`
		Description          string   `json:"description"`
		URL                  string   `json:"url"`
		Version              string   `json:"version"`
		Skills               []any    `json:"skills"`
		SecuritySchemes      []string `json:"security_schemes"`
		SecurityRequirements []string `json:"security_requirements"`
	} `json:"a2a"`
	TLS *struct {
		Issuer        string `json:"issuer"`
		NotAfter      string `json:"not_after"`
		SelfSigned    bool   `json:"self_signed"`
		Expired       bool   `json:"expired"`
		HostnameValid bool   `json:"hostname_valid"`
	} `json:"tls"`
}

func importMCPMap(c *Catalog, data []byte, path, now string) (MergeStats, error) {
	var st MergeStats
	var inv struct {
		Schema     string        `json:"schema"`
		Engagement string        `json:"engagement"`
		Assets     []mcpmapAsset `json:"assets"`
	}
	if err := json.Unmarshal(data, &inv); err != nil {
		return st, fmt.Errorf("parse MCPMap inventory: %w", err)
	}
	if inv.Schema != "mcpmap.inventory/v1" {
		return st, fmt.Errorf("unsupported MCPMap inventory schema %q (want mcpmap.inventory/v1)", inv.Schema)
	}
	eng := firstNonEmpty(inv.Engagement, strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	for _, a := range inv.Assets {
		seen := firstNonEmpty(a.ObservedAt, now)
		obs := Observation{Source: "mcpmap", Ref: firstNonEmpty(inv.Engagement, filepath.Base(path)), URL: a.URL, State: a.State, Engagement: inv.Engagement, ObservedAt: seen, LastSeen: seen}
		attrs := map[string]any{"mcpmap_kind": a.Kind, "mcpmap_state": a.State}
		if inv.Engagement != "" {
			attrs["mcpmap_engagement"] = inv.Engagement
		}
		if a.Source != "" {
			attrs["mcpmap_discovery_source"] = a.Source
		}
		if a.Server != "" {
			attrs["http_server"] = a.Server
		}
		if a.TLS != nil {
			attrs["tls_self_signed"] = a.TLS.SelfSigned
			attrs["tls_expired"] = a.TLS.Expired
			attrs["tls_hostname_valid"] = a.TLS.HostnameValid
			if a.TLS.Issuer != "" {
				attrs["tls_issuer"] = a.TLS.Issuer
			}
			if a.TLS.NotAfter != "" {
				attrs["tls_not_after"] = a.TLS.NotAfter
			}
		}
		switch strings.ToLower(strings.TrimSpace(a.Kind)) {
		case "mcp":
			name := firstNonEmpty(a.Host, a.URL)
			m := MCPServer{
				ID: MCPServerID(a.URL, "", ""), Name: name, Transport: transportFromPath(a.URL), URL: a.URL,
				State: a.State, InternetExposed: a.State == "reachable", Source: "mcpmap",
				Attributes: attrs, FirstSeen: seen, LastSeen: seen, Observations: []Observation{obs},
			}
			if a.MCP != nil {
				if a.MCP.ServerName != "" {
					m.ServerName = a.MCP.ServerName
					m.Name = a.MCP.ServerName + " (" + name + ")"
				}
				m.ServerVersion = a.MCP.ServerVersion
				m.ProtocolVersion = a.MCP.ProtocolVersion
				if a.MCP.Unauthenticated {
					m.Auth = "unauthenticated"
				} else if a.MCP.AuthRequired {
					m.Auth = "required"
					if len(a.MCP.AuthSchemes) > 0 {
						m.Auth = strings.ToLower(a.MCP.AuthSchemes[0])
					}
				} else if a.State == "reachable" {
					m.Auth = "none"
				}
				attrs["capabilities"] = a.MCP.Capabilities
				if len(a.MCP.AuthSchemes) > 0 {
					attrs["auth_schemes"] = a.MCP.AuthSchemes
				}
				for _, t := range a.MCP.Tools {
					if strings.TrimSpace(t.Name) == "" {
						continue
					}
					m.Tools = append(m.Tools, Tool{Name: t.Name, Description: t.Description, ReadOnlyHint: t.ReadOnlyHint, DestructiveHint: t.DestructiveHint})
				}
			}
			added, mst := c.MergeMCPServer(m)
			if added {
				st.MCPAdded++
			} else if mst != nil {
				st.MCPUpdated += mst.MCPUpdated
				st.ToolsAdded += mst.ToolsAdded
			}
		case "a2a":
			agentURL := a.URL
			displayName := firstNonEmpty(a.Host, a.URL)
			ag := Agent{
				ID: AgentID("a2a", displayName, agentURL), Name: displayName, Kind: "a2a", Provider: "mcpmap",
				URL: agentURL, InternetExposed: a.State == "reachable", Source: "mcpmap",
				Attributes: attrs, FirstSeen: seen, LastSeen: seen, Observations: []Observation{obs},
			}
			if a.A2A != nil {
				if a.A2A.Name != "" {
					ag.Name = a.A2A.Name
					if a.Host != "" && !strings.EqualFold(a.Host, a.A2A.Name) {
						ag.Name = a.A2A.Name + " (" + a.Host + ")"
					}
				}
				if a.A2A.Description != "" {
					attrs["description"] = a.A2A.Description
				}
				if a.A2A.Version != "" {
					attrs["version"] = a.A2A.Version
				}
				if a.A2A.URL != "" {
					attrs["agent_url"] = a.A2A.URL
				}
				attrs["security_schemes"] = a.A2A.SecuritySchemes
				attrs["security_requirements"] = a.A2A.SecurityRequirements
			}
			// Skills: accept string skills or agent-card skill objects.
			var skillIDs []string
			if a.A2A != nil {
				for _, raw := range a.A2A.Skills {
					name, desc := "", ""
					extra := map[string]any{}
					switch x := raw.(type) {
					case string:
						name = x
					case map[string]any:
						if v, ok := x["name"].(string); ok {
							name = v
						}
						if v, ok := x["id"].(string); ok && name == "" {
							name = v
						}
						if v, ok := x["description"].(string); ok {
							desc = v
						}
						if v, ok := x["tags"].([]any); ok {
							var tags []string
							for _, t := range v {
								if s, ok := t.(string); ok {
									tags = append(tags, s)
								}
							}
							extra["tags"] = tags
						}
						if v, ok := x["examples"].([]any); ok {
							var ex []string
							for _, t := range v {
								if s, ok := t.(string); ok {
									ex = append(ex, s)
								}
							}
							extra["examples"] = ex
						}
					}
					name = strings.TrimSpace(name)
					if name == "" {
						continue
					}
					owner := firstNonEmpty(a.A2A.Name, displayName)
					sk := Skill{
						ID: SkillID("a2a", owner, name), Name: name, Description: desc, Kind: "a2a",
						AgentID: ag.ID, AgentName: owner, Owner: owner, Provider: "mcpmap",
						Source: "mcpmap", Attributes: extra, Observations: []Observation{obs},
					}
					sk.Tags = append(sk.Tags, stringList(extra["tags"])...)
					sk.Examples = append(sk.Examples, stringList(extra["examples"])...)
					delete(sk.Attributes, "tags")
					delete(sk.Attributes, "examples")
					if strings.TrimSpace(desc) == "" {
						delete(sk.Attributes, "description")
					}
					added, sst := c.MergeSkill(sk)
					if added {
						st.SkillsAdded++
					} else {
						st.SkillsUpdated += sst.SkillsUpdated
					}
					skillIDs = append(skillIDs, sk.ID)
				}
			}
			ag.Skills = skillIDs
			added, ast := c.MergeAgent(ag)
			if added {
				st.AgentsAdded++
			} else {
				st.AgentsUpdated += ast.AgentsUpdated
			}
		}
	}
	// Attach MCPMap risk findings to catalog entries (if the artifact is a
	// combined inventory+findings JSON, e.g. a report export).
	_ = eng
	return st, nil
}

func stringList(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func transportFromPath(rawURL string) string {
	u := strings.ToLower(rawURL)
	switch {
	case strings.Contains(u, "/sse") || strings.Contains(u, "/messages"):
		return "sse"
	case strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://"):
		return "streamable"
	}
	return ""
}

// ---------- AIG snapshot ----------

type aigSnapshot struct {
	Schema string `json:"schema"`
	Nodes  []struct {
		ID              string         `json:"id"`
		Type            string         `json:"type"`
		Name            string         `json:"name"`
		Provider        string         `json:"provider"`
		Environment     string         `json:"environment"`
		Owner           string         `json:"owner"`
		InternetExposed bool           `json:"internet_exposed"`
		Sensitivity     string         `json:"sensitivity"`
		Attributes      map[string]any `json:"attributes"`
		Source          string         `json:"source"`
	} `json:"nodes"`
	Edges []struct {
		From     string `json:"from"`
		To       string `json:"to"`
		Type     string `json:"type"`
		Evidence string `json:"evidence"`
	} `json:"edges"`
}

func importAIG(c *Catalog, data []byte, path, now string) (MergeStats, error) {
	var st MergeStats
	var snap aigSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return st, fmt.Errorf("parse AIG snapshot: %w", err)
	}
	if snap.Schema != "" && snap.Schema != "agent-identity-graph/v1" && snap.Schema != "agent-identity-graph.snapshot/v1" {
		return st, fmt.Errorf("unsupported AIG snapshot schema %q", snap.Schema)
	}
	ref := filepath.Base(path)
	obs := Observation{Source: "aig", Ref: ref, ObservedAt: now, LastSeen: now}
	// Map AIG node IDs to catalog IDs.
	mcpIDs := map[string]string{}
	agentIDs := map[string]string{}
	nodeByID := map[string]int{}
	for i, n := range snap.Nodes {
		nodeByID[n.ID] = i
	}
	for _, n := range snap.Nodes {
		attrStr := func(k string) string {
			if n.Attributes == nil {
				return ""
			}
			if s, ok := n.Attributes[k].(string); ok {
				return s
			}
			return ""
		}
		switch n.Type {
		case "MCPServer":
			url := attrStr("url")
			name := n.Name
			id := MCPServerID(url, name, "")
			if strings.HasPrefix(n.ID, "mcp:mcpmap-") {
				// MCPMap-imported nodes: keep name, URL if recorded.
				id = MCPServerID(url, name, "")
			}
			mcpIDs[n.ID] = id
			added, mst := c.MergeMCPServer(MCPServer{
				ID: id, Name: name, URL: url, Provider: n.Provider, Environment: n.Environment, Owner: n.Owner,
				InternetExposed: n.InternetExposed, ServerName: attrStr("mcpmap_server_name"), ServerVersion: attrStr("mcpmap_server_version"),
				ProtocolVersion: attrStr("mcpmap_protocol_version"), Source: "aig",
				Attributes: map[string]any{"aig_id": n.ID, "aig_sensitivity": n.Sensitivity}, Observations: []Observation{obs},
			})
			if added {
				st.MCPAdded++
			} else {
				st.MCPUpdated += mst.MCPUpdated
			}
		case "Agent":
			url := attrStr("url")
			if url == "" {
				url = attrStr("mcpmap_url")
			}
			kind := "manifest"
			if strings.HasPrefix(n.ID, "agent:mcpmap-") || n.Provider == "mcpmap" || attrStr("mcpmap_url") != "" {
				kind = "a2a"
			}
			id := AgentID(kind, n.Name, url)
			if url == "" {
				id = AgentID(kind, n.Name, "")
				if kind == "a2a" {
					id = "agent:" + NormalizeKey(strings.TrimPrefix(n.ID, "agent:"))
				}
			}
			agentIDs[n.ID] = id
			added, ast := c.MergeAgent(Agent{
				ID: id, Name: n.Name, Kind: kind, Provider: n.Provider, Environment: n.Environment, Owner: n.Owner,
				Harness: attrStr("harness"), URL: url, InternetExposed: n.InternetExposed, Source: "aig",
				Attributes: map[string]any{"aig_id": n.ID}, Observations: []Observation{obs},
			})
			if added {
				st.AgentsAdded++
			} else {
				st.AgentsUpdated += ast.AgentsUpdated
			}
		}
	}
	// Tools (exposes edges from MCPServer) and agent -> mcp (uses edges).
	for _, e := range snap.Edges {
		fromNode, fromOK := nodeByID[e.From]
		toNode, toOK := nodeByID[e.To]
		if !fromOK || !toOK {
			// Edge references a node that is not present in the snapshot: skip it
			// rather than indexing node 0 (which silently mis-attributes the edge
			// or panics when the snapshot has no nodes at all).
			continue
		}
		from, to := snap.Nodes[fromNode], snap.Nodes[toNode]
		if e.Type == "exposes" && from.Type == "MCPServer" && to.Type == "Tool" {
			mcpID, ok := mcpIDs[e.From]
			if !ok || mcpID == "" {
				continue
			}
			_, mst := c.MergeMCPServer(MCPServer{ID: mcpID, Source: "aig", Tools: []Tool{{Name: shortToolName(to.Name)}}})
			if mst != nil {
				st.ToolsAdded += mst.ToolsAdded
			}
		}
		if e.Type == "uses" && from.Type == "Agent" && to.Type == "MCPServer" {
			if aid, ok := agentIDs[e.From]; ok && mcpIDs[e.To] != "" {
				_, ast := c.MergeAgent(Agent{ID: aid, Source: "aig", MCPServers: []string{mcpIDs[e.To]}})
				if ast != nil {
					st.AgentsUpdated += ast.AgentsUpdated
				}
			}
		}
		if e.Type == "uses" && from.Type == "MCPServer" && to.Type == "Agent" {
			if aid, ok := agentIDs[e.To]; ok && mcpIDs[e.From] != "" {
				_, ast := c.MergeAgent(Agent{ID: aid, Source: "aig", MCPServers: []string{mcpIDs[e.From]}})
				if ast != nil {
					st.AgentsUpdated += ast.AgentsUpdated
				}
			}
		}
	}
	if st.MCPAdded == 0 && st.MCPUpdated == 0 && st.AgentsAdded == 0 && st.AgentsUpdated == 0 {
		// Snapshot without Agent/MCPServer nodes is still a valid import.
		st.SourcesRecorded += 0
	}
	return st, nil
}

func shortToolName(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 && i+1 < len(name) {
		return name[i+1:]
	}
	return name
}

// ---------- agent-preflight ----------

func importAgentPreflight(c *Catalog, data []byte, path, now string) (MergeStats, error) {
	var st MergeStats
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return st, fmt.Errorf("parse agent-preflight report: %w", err)
	}
	ref := filepath.Base(path)
	obs := Observation{Source: "agent-preflight", Ref: ref, ObservedAt: now, LastSeen: now}
	target, _ := doc["target"].(string)
	harness, _ := doc["agent"].(string)
	// Findings list.
	findings := preflightFindings(doc["findings"])
	agentName := firstNonEmpty(extractBase(target), harness, "local-agent")
	agentID := "agent:" + NormalizeKey(agentName)
	ag := Agent{
		ID: agentID, Name: agentName, Kind: "coding-agent", Harness: harness, Source: "agent-preflight",
		Attributes: map[string]any{"target": target}, Observations: []Observation{obs},
	}
	// Optional explicit inventory-like sections (agent-preflight AI-BOM/check exports
	// use varying keys; accept a few common shapes defensively).
	for _, s := range preflightMCPServers(doc) {
		name := firstNonEmpty(s.name, "mcp")
		m := MCPServer{
			ID: MCPServerID(s.url, name, ""), Name: name, Transport: s.transport, URL: s.url, Command: s.command, Args: s.args,
			Auth: s.auth, Harness: harness, OwnerAgent: agentName, Source: "agent-preflight",
			Attributes: s.attrs, Observations: []Observation{obs},
		}
		m.Findings = append(m.Findings, s.findings...)
		added, mst := c.MergeMCPServer(m)
		if added {
			st.MCPAdded++
		} else {
			st.MCPUpdated += mst.MCPUpdated
		}
		ag.MCPServers = append(ag.MCPServers, m.ID)
	}
	for _, sk := range preflightSkills(doc) {
		skill := Skill{
			ID: SkillID("skillmd", agentName, sk.name), Name: sk.name, Description: sk.description, Kind: sk.kind,
			AgentID: agentID, AgentName: agentName, Owner: agentName, Source: "agent-preflight", Observations: []Observation{obs},
		}
		added, sst := c.MergeSkill(skill)
		if added {
			st.SkillsAdded++
		} else {
			st.SkillsUpdated += sst.SkillsUpdated
		}
		ag.Skills = append(ag.Skills, skill.ID)
	}
	// Findings: attach to the agent and, when a rule/path mentions an MCP
	// server name, also to the matching catalog MCP entry.
	for _, f := range findings {
		ref := FindingRef{Source: "agent-preflight", RuleID: f.rule, Severity: f.severity, Title: f.title, ID: f.id}
		ag.Findings = append(ag.Findings, ref)
		if f.server != "" {
			mcpID := MCPServerID("", f.server, "")
			if mcpID == "mcp:"+NormalizeKey(f.server) {
				c.MergeMCPServer(MCPServer{ID: mcpID, Source: "agent-preflight", Findings: []FindingRef{ref}})
			}
			// If the server is referenced by the agent, point at that entry.
			for _, mid := range ag.MCPServers {
				c.MergeMCPServer(MCPServer{ID: mid, Findings: []FindingRef{ref}})
			}
		}
	}
	added, ast := c.MergeAgent(ag)
	if added {
		st.AgentsAdded++
	} else {
		st.AgentsUpdated += ast.AgentsUpdated
	}
	return st, nil
}

type pfFinding struct {
	rule, severity, title, id, server string
}

func preflightFindings(v any) []pfFinding {
	var out []pfFinding
	list, _ := v.([]any)
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		get := func(keys ...string) string {
			for _, k := range keys {
				if s, ok := m[k].(string); ok && s != "" {
					return s
				}
			}
			return ""
		}
		f := pfFinding{
			rule:     firstNonEmpty(get("rule_id", "ruleId", "rule", "id", "check"), "unknown"),
			severity: firstNonEmpty(get("severity", "level"), "info"),
			title:    firstNonEmpty(get("title", "message")),
			id:       firstNonEmpty(get("id", "rule_id", "ruleId")),
			server:   firstNonEmpty(get("server", "mcp_server", "mcpServer", "mcp"), nestedString(m, "details", "server"), nestedString(m, "evidence", "server")),
		}
		if f.rule != "unknown" && f.id == "" {
			f.id = f.rule
		}
		out = append(out, f)
	}
	return out
}

func nestedString(m map[string]any, path ...string) string {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = mm[p]
	}
	if s, ok := cur.(string); ok {
		return s
	}
	return ""
}

type pfMCP struct {
	name, url, command, transport, auth string
	args                                []string
	attrs                               map[string]any
	findings                            []FindingRef
}

func preflightMCPServers(doc map[string]any) []pfMCP {
	var out []pfMCP
	seen := map[string]bool{}
	add := func(name string, m map[string]any) {
		if m == nil || strings.TrimSpace(name) == "" && m["url"] == nil && m["command"] == nil {
			return
		}
		s := pfMCP{name: name}
		if v, ok := m["url"].(string); ok {
			s.url = v
		} else if v, ok := m["endpoint"].(string); ok {
			s.url = v
		}
		if v, ok := m["command"].(string); ok {
			s.command = v
		}
		if cmd, ok := m["command"].([]any); ok && len(cmd) > 0 {
			if first, ok := cmd[0].(string); ok {
				s.command = first
			}
			for _, a := range cmd[1:] {
				if str, ok := a.(string); ok {
					s.args = append(s.args, str)
				}
			}
		}
		if len(s.args) == 0 {
			if arr, ok := m["args"].([]any); ok {
				for _, a := range arr {
					if str, ok := a.(string); ok {
						s.args = append(s.args, str)
					}
				}
			}
		}
		if v, ok := m["transport"].(string); ok {
			s.transport = v
		} else if s.url != "" {
			s.transport = transportFromPath(s.url)
		} else if s.command != "" {
			s.transport = "stdio"
		}
		for _, k := range []string{"auth", "authentication"} {
			if v, ok := m[k].(string); ok {
				s.auth = v
				break
			}
		}
		s.attrs = map[string]any{}
		for _, k := range []string{"client", "source", "path", "file", "owner", "description"} {
			if v, ok := m[k]; ok {
				s.attrs[k] = v
			}
		}
		if seen[s.name+"|"+s.url+"|"+s.command] {
			return
		}
		seen[s.name+"|"+s.url+"|"+s.command] = true
		out = append(out, s)
	}
	for _, key := range []string{"mcp_servers", "mcpServers", "servers"} {
		switch x := doc[key].(type) {
		case []any:
			for _, item := range x {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				name, _ := m["name"].(string)
				add(name, m)
			}
		case map[string]any:
			for name, item := range x {
				if m, ok := item.(map[string]any); ok {
					add(name, m)
				}
			}
		}
	}
	return out
}

type pfSkill struct{ name, description, kind string }

func preflightSkills(doc map[string]any) []pfSkill {
	var out []pfSkill
	seen := map[string]bool{}
	add := func(name, desc, kind string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[strings.ToLower(name)] {
			return
		}
		seen[strings.ToLower(name)] = true
		if kind == "" {
			kind = "skill"
		}
		out = append(out, pfSkill{name: name, description: desc, kind: kind})
	}
	for _, key := range []string{"skills", "agent_skills", "agentSkills"} {
		switch x := doc[key].(type) {
		case []any:
			for _, item := range x {
				switch it := item.(type) {
				case string:
					add(it, "", "")
				case map[string]any:
					name, _ := it["name"].(string)
					desc, _ := it["description"].(string)
					kind, _ := it["kind"].(string)
					add(name, desc, kind)
				}
			}
		case map[string]any:
			for name, item := range x {
				switch it := item.(type) {
				case string:
					add(name, it, "")
				case map[string]any:
					desc, _ := it["description"].(string)
					kind, _ := it["kind"].(string)
					add(name, desc, kind)
				default:
					add(name, "", "")
				}
			}
		}
	}
	return out
}

// ---------- AgentIR case manifest ----------

type agentirManifest struct {
	Schema     string `json:"schema"`
	CreatedAt  string `json:"created_at"`
	SourceRoot string `json:"source_root"`
	Tool       string `json:"tool"`
	Files      []struct {
		ID           string `json:"id"`
		OriginalPath string `json:"original_path"`
		EvidencePath string `json:"evidence_path"`
		SHA256       string `json:"sha256"`
		Size         int64  `json:"size"`
		Harness      string `json:"harness"`
		Category     string `json:"category"`
		CollectedAt  string `json:"collected_at"`
	} `json:"files"`
}

// importAgentIR catalogs the harnesses represented in an AgentIR case
// manifest (agentir.case/v1). One coding-agent entry is produced per harness
// with artifact counts and categories; evidence contents are never read.
func importAgentIR(c *Catalog, data []byte, path, now string) (MergeStats, error) {
	var st MergeStats
	var m agentirManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return st, fmt.Errorf("parse AgentIR manifest: %w", err)
	}
	if m.Schema != "agentir.case/v1" {
		return st, fmt.Errorf("unsupported AgentIR manifest schema %q (want agentir.case/v1)", m.Schema)
	}
	if len(m.Files) == 0 {
		return st, fmt.Errorf("AgentIR manifest has no files")
	}
	ids := map[string]bool{}
	type harnessSummary struct {
		artifacts   int
		categories  map[string]bool
		first, last string
	}
	byHarness := map[string]*harnessSummary{}
	for i, f := range m.Files {
		if strings.TrimSpace(f.ID) == "" {
			return st, fmt.Errorf("AgentIR manifest file %d has empty id", i)
		}
		if ids[f.ID] {
			return st, fmt.Errorf("AgentIR manifest has duplicate file id %q", f.ID)
		}
		ids[f.ID] = true
		harness := strings.TrimSpace(f.Harness)
		if harness == "" {
			continue
		}
		hs := byHarness[harness]
		if hs == nil {
			hs = &harnessSummary{categories: map[string]bool{}}
			byHarness[harness] = hs
		}
		hs.artifacts++
		if cat := strings.TrimSpace(f.Category); cat != "" {
			hs.categories[cat] = true
		}
		if ts := strings.TrimSpace(f.CollectedAt); ts != "" {
			hs.first, hs.last = mergeTime(hs.first, ts)
		}
	}
	ref := filepath.Base(path)
	seen := firstNonEmpty(strings.TrimSpace(m.CreatedAt), now)
	harnesses := make([]string, 0, len(byHarness))
	for h := range byHarness {
		harnesses = append(harnesses, h)
	}
	sort.Strings(harnesses)
	for _, harness := range harnesses {
		hs := byHarness[harness]
		cats := make([]string, 0, len(hs.categories))
		for cat := range hs.categories {
			cats = append(cats, cat)
		}
		sort.Strings(cats)
		first, last := mergeTime(hs.first, hs.last)
		first, last = firstNonEmpty(first, seen), firstNonEmpty(last, seen)
		attrs := map[string]any{
			"agentir_artifacts":  hs.artifacts,
			"agentir_categories": cats,
		}
		if strings.TrimSpace(m.Tool) != "" {
			attrs["agentir_tool"] = strings.TrimSpace(m.Tool)
		}
		if strings.TrimSpace(m.CreatedAt) != "" {
			attrs["agentir_case_created_at"] = strings.TrimSpace(m.CreatedAt)
		}
		ag := Agent{
			ID:         "agent:agentir/" + NormalizeKey(harness),
			Name:       harness + " (agentir)",
			Kind:       "coding-agent",
			Harness:    harness,
			Source:     "agentir",
			Attributes: attrs,
			FirstSeen:  first,
			LastSeen:   last,
			Observations: []Observation{{
				Source: "agentir", Ref: ref, ObservedAt: firstNonEmpty(seen, first), LastSeen: last,
			}},
		}
		added, ast := c.MergeAgent(ag)
		if added {
			st.AgentsAdded++
		} else if ast != nil {
			st.AgentsUpdated += ast.AgentsUpdated
		}
	}
	return st, nil
}

func extractBase(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	target = strings.TrimRight(strings.ReplaceAll(target, "\\", "/"), "/")
	if i := strings.LastIndex(target, "/"); i >= 0 && i+1 < len(target) {
		return target[i+1:]
	}
	return target
}
