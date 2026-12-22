package catalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// RenderJSON renders the full catalog (or a query result) as indented JSON.
func RenderJSON(c *Catalog) (string, error) {
	c.Normalize()
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

// RenderQueryText renders a human-readable result list.
func RenderQueryText(r QueryResult) string {
	var b strings.Builder
	now := r.Query.Now
	if now.IsZero() {
		now = time.Now()
	}
	entries := len(r.Agents) + len(r.MCPServers) + len(r.Skills)
	fmt.Fprintf(&b, "agents=%d mcp_servers=%d skills=%d\n", len(r.Agents), len(r.MCPServers), len(r.Skills))
	if entries == 0 {
		b.WriteString("no matching catalog entries\n")
		return b.String()
	}
	if len(r.Agents) > 0 {
		b.WriteString("\nAgents:\n")
		for _, a := range r.Agents {
			flags := []string{firstNonEmpty(a.Kind, "agent")}
			if a.Harness != "" {
				flags = append(flags, "harness="+a.Harness)
			}
			if a.InternetExposed {
				flags = append(flags, "exposed")
			}
			if len(a.Skills) > 0 {
				flags = append(flags, fmt.Sprintf("skills=%d", len(a.Skills)))
			}
			if len(a.MCPServers) > 0 {
				flags = append(flags, fmt.Sprintf("mcp=%d", len(a.MCPServers)))
			}
			if len(a.Findings) > 0 {
				flags = append(flags, fmt.Sprintf("findings=%d", len(a.Findings)))
			}
			flags = append(flags, attestationFlags(a.Owner, a.Attestation, now)...)
			fmt.Fprintf(&b, "  %s\n    name=%s source=%s %s\n", a.ID, a.Name, firstNonEmpty(a.Source, "?"), strings.Join(flags, " "))
		}
	}
	if len(r.MCPServers) > 0 {
		b.WriteString("\nMCP servers:\n")
		for _, m := range r.MCPServers {
			flags := []string{}
			if m.Transport != "" {
				flags = append(flags, "transport="+m.Transport)
			}
			if m.State != "" {
				flags = append(flags, "state="+m.State)
			}
			if m.Auth != "" {
				flags = append(flags, "auth="+m.Auth)
			}
			if m.InternetExposed {
				flags = append(flags, "exposed")
			}
			if len(m.Tools) > 0 {
				flags = append(flags, fmt.Sprintf("tools=%d", len(m.Tools)))
			}
			if len(m.Findings) > 0 {
				flags = append(flags, fmt.Sprintf("findings=%d", len(m.Findings)))
			}
			flags = append(flags, attestationFlags(m.Owner, m.Attestation, now)...)
			fmt.Fprintf(&b, "  %s\n    name=%s source=%s %s\n", m.ID, m.Name, firstNonEmpty(m.Source, "?"), strings.Join(flags, " "))
		}
	}
	if len(r.Skills) > 0 {
		b.WriteString("\nSkills:\n")
		for _, s := range r.Skills {
			extra := attestationFlags(s.Owner, s.Attestation, now)
			suffix := ""
			if len(extra) > 0 {
				suffix = " " + strings.Join(extra, " ")
			}
			fmt.Fprintf(&b, "  %s\n    name=%s owner=%s kind=%s source=%s%s\n", s.ID, s.Name, firstNonEmpty(s.AgentName, s.Owner, "-"), firstNonEmpty(s.Kind, "skill"), firstNonEmpty(s.Source, "?"), suffix)
		}
	}
	return b.String()
}

// attestationFlags renders ownership/expiry annotations for text output.
func attestationFlags(owner string, att *Attestation, now time.Time) []string {
	var flags []string
	if strings.TrimSpace(owner) != "" {
		flags = append(flags, "owner="+owner)
	}
	if att != nil && strings.TrimSpace(att.Expires) != "" {
		flags = append(flags, "expires="+att.Expires)
		if IsExpired(att, now) {
			flags = append(flags, "EXPIRED")
		}
	}
	return flags
}

// RenderQueryMarkdown renders a Markdown table view of the query result.
func RenderQueryMarkdown(r QueryResult) string {
	var b strings.Builder
	b.WriteString("# Agent catalog\n\n")
	fmt.Fprintf(&b, "agents=%d, mcp_servers=%d, skills=%d\n\n", len(r.Agents), len(r.MCPServers), len(r.Skills))
	if len(r.Agents) > 0 {
		b.WriteString("## Agents\n\n| ID | Name | Kind | Source | Skills | Exposed | Findings |\n|---|---|---|---|---:|---|---:|\n")
		for _, a := range r.Agents {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %d | %v | %d |\n", a.ID, mdCell(a.Name), firstNonEmpty(a.Kind, "-"), firstNonEmpty(a.Source, "-"), len(a.Skills), a.InternetExposed, len(a.Findings))
		}
		b.WriteString("\n")
	}
	if len(r.MCPServers) > 0 {
		b.WriteString("## MCP servers\n\n| ID | Name | Transport | State | Source | Tools | Exposed | Findings |\n|---|---|---|---|---|---:|---|---:|\n")
		for _, m := range r.MCPServers {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s | %d | %v | %d |\n", m.ID, mdCell(m.Name), firstNonEmpty(m.Transport, "-"), firstNonEmpty(m.State, "-"), firstNonEmpty(m.Source, "-"), len(m.Tools), m.InternetExposed, len(m.Findings))
		}
		b.WriteString("\n")
	}
	if len(r.Skills) > 0 {
		b.WriteString("## Skills\n\n| ID | Name | Owner | Kind | Source |\n|---|---|---|---|---|\n")
		for _, s := range r.Skills {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", s.ID, mdCell(s.Name), mdCell(firstNonEmpty(s.AgentName, s.Owner, "-")), firstNonEmpty(s.Kind, "skill"), firstNonEmpty(s.Source, "-"))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// RenderCSV renders a flat CSV export of all catalog entries
// (kind,id,name,source,owner,environment,url,transport,state,auth,exposed,tools,skills,findings).
func RenderCSV(c *Catalog) string {
	c.Normalize()
	var b strings.Builder
	b.WriteString("kind,id,name,source,owner,environment,url,transport,state,auth,exposed,tools,skills,findings\n")
	csvCell := func(s string) string {
		if strings.ContainsAny(s, ",\"\n\r") {
			return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\""
		}
		return s
	}
	row := func(fields ...string) {
		for i := range fields {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(csvCell(fields[i]))
		}
		b.WriteByte('\n')
	}
	for _, a := range c.Agents {
		row("agent", a.ID, a.Name, a.Source, firstNonEmpty(a.Owner, a.Harness, a.Kind), a.Environment, a.URL, "", "", "", fmt.Sprint(a.InternetExposed), fmt.Sprint(len(a.MCPServers)), fmt.Sprint(len(a.Skills)), fmt.Sprint(len(a.Findings)))
	}
	for _, m := range c.MCPServers {
		row("mcp", m.ID, m.Name, m.Source, firstNonEmpty(m.Owner, m.OwnerAgent), m.Environment, m.URL, m.Transport, m.State, m.Auth, fmt.Sprint(m.InternetExposed), fmt.Sprint(len(m.Tools)), "0", fmt.Sprint(len(m.Findings)))
	}
	for _, s := range c.Skills {
		row("skill", s.ID, s.Name, s.Source, firstNonEmpty(s.AgentName, s.Owner), s.Environment, "", "", "", "", "false", "0", "0", "0")
	}
	return b.String()
}

// Diff is the comparison between two catalog snapshots.
type Diff struct {
	AgentsAdded   []string `json:"agents_added,omitempty"`
	AgentsRemoved []string `json:"agents_removed,omitempty"`
	AgentsChanged []string `json:"agents_changed,omitempty"`
	MCPAdded      []string `json:"mcp_servers_added,omitempty"`
	MCPRemoved    []string `json:"mcp_servers_removed,omitempty"`
	MCPChanged    []string `json:"mcp_servers_changed,omitempty"`
	SkillsAdded   []string `json:"skills_added,omitempty"`
	SkillsRemoved []string `json:"skills_removed,omitempty"`
	SkillsChanged []string `json:"skills_changed,omitempty"`
}

// Empty reports whether the two catalogs have no differences.
func (d Diff) Empty() bool {
	return len(d.AgentsAdded)+len(d.AgentsRemoved)+len(d.AgentsChanged)+len(d.MCPAdded)+len(d.MCPRemoved)+len(d.MCPChanged)+len(d.SkillsAdded)+len(d.SkillsRemoved)+len(d.SkillsChanged) == 0
}

func canonicalJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// DiffCatalogs compares two catalogs by entity ID, ignoring observation and
// timestamp metadata so re-imports of unchanged artifacts produce no diff.
func DiffCatalogs(oldC, newC *Catalog) Diff {
	oldC.Normalize()
	newC.Normalize()
	var d Diff
	compare := func(olds, news []string, oldMap, newMap map[string]string, added, removed, changed *[]string) {
		for id, nc := range newMap {
			oc, ok := oldMap[id]
			if !ok {
				*added = append(*added, id)
			} else if oc != nc {
				*changed = append(*changed, id)
			}
		}
		for id := range oldMap {
			if _, ok := newMap[id]; !ok {
				*removed = append(*removed, id)
			}
		}
	}
	oldAgents := map[string]string{}
	for _, a := range oldC.Agents {
		cp := a
		cp.Observations, cp.FirstSeen, cp.LastSeen = nil, "", ""
		cp.Attributes = withoutVolatile(cp.Attributes)
		oldAgents[a.ID] = canonicalJSON(cp)
	}
	newAgents := map[string]string{}
	for _, a := range newC.Agents {
		cp := a
		cp.Observations, cp.FirstSeen, cp.LastSeen = nil, "", ""
		cp.Attributes = withoutVolatile(cp.Attributes)
		newAgents[a.ID] = canonicalJSON(cp)
	}
	compare(nil, nil, oldAgents, newAgents, &d.AgentsAdded, &d.AgentsRemoved, &d.AgentsChanged)

	oldMCP := map[string]string{}
	for _, m := range oldC.MCPServers {
		cp := m
		cp.Observations, cp.FirstSeen, cp.LastSeen = nil, "", ""
		cp.Attributes = withoutVolatile(cp.Attributes)
		oldMCP[m.ID] = canonicalJSON(cp)
	}
	newMCP := map[string]string{}
	for _, m := range newC.MCPServers {
		cp := m
		cp.Observations, cp.FirstSeen, cp.LastSeen = nil, "", ""
		cp.Attributes = withoutVolatile(cp.Attributes)
		newMCP[m.ID] = canonicalJSON(cp)
	}
	compare(nil, nil, oldMCP, newMCP, &d.MCPAdded, &d.MCPRemoved, &d.MCPChanged)

	oldSkills := map[string]string{}
	for _, s := range oldC.Skills {
		cp := s
		cp.Observations = nil
		oldSkills[s.ID] = canonicalJSON(cp)
	}
	newSkills := map[string]string{}
	for _, s := range newC.Skills {
		cp := s
		cp.Observations = nil
		newSkills[s.ID] = canonicalJSON(cp)
	}
	compare(nil, nil, oldSkills, newSkills, &d.SkillsAdded, &d.SkillsRemoved, &d.SkillsChanged)
	d.sort()
	return d
}

func withoutVolatile(attrs map[string]any) map[string]any {
	if attrs == nil {
		return nil
	}
	out := map[string]any{}
	for k, v := range attrs {
		// AIG source IDs are provenance, not catalog identity.
		if strings.HasPrefix(k, "aig_") || strings.HasPrefix(k, "mcpmap_discovery") {
			continue
		}
		out[k] = v
	}
	return out
}

func (d *Diff) sort() {
	for _, s := range [][]string{d.AgentsAdded, d.AgentsRemoved, d.AgentsChanged, d.MCPAdded, d.MCPRemoved, d.MCPChanged, d.SkillsAdded, d.SkillsRemoved, d.SkillsChanged} {
		sort.Strings(s)
	}
}

// RenderDiffText renders a compact diff summary.
func RenderDiffText(d Diff) string {
	var b strings.Builder
	rows := []struct {
		label string
		list  []string
	}{
		{"agents added", d.AgentsAdded}, {"agents removed", d.AgentsRemoved}, {"agents changed", d.AgentsChanged},
		{"mcp_servers added", d.MCPAdded}, {"mcp_servers removed", d.MCPRemoved}, {"mcp_servers changed", d.MCPChanged},
		{"skills added", d.SkillsAdded}, {"skills removed", d.SkillsRemoved}, {"skills changed", d.SkillsChanged},
	}
	any := false
	for _, r := range rows {
		if len(r.list) == 0 {
			continue
		}
		any = true
		fmt.Fprintf(&b, "%s (%d):\n", r.label, len(r.list))
		for _, id := range r.list {
			fmt.Fprintf(&b, "  %s\n", id)
		}
	}
	if !any {
		b.WriteString("no differences\n")
	}
	return b.String()
}

// RenderDiffMarkdown renders a Markdown diff.
func RenderDiffMarkdown(d Diff) string {
	var b bytes.Buffer
	b.WriteString("# Agent catalog diff\n\n")
	if d.Empty() {
		b.WriteString("No differences.\n")
		return b.String()
	}
	rows := []struct {
		label string
		list  []string
	}{
		{"Agents added", d.AgentsAdded}, {"Agents removed", d.AgentsRemoved}, {"Agents changed", d.AgentsChanged},
		{"MCP servers added", d.MCPAdded}, {"MCP servers removed", d.MCPRemoved}, {"MCP servers changed", d.MCPChanged},
		{"Skills added", d.SkillsAdded}, {"Skills removed", d.SkillsRemoved}, {"Skills changed", d.SkillsChanged},
	}
	for _, r := range rows {
		if len(r.list) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s (%d)\n\n", r.label, len(r.list))
		for _, id := range r.list {
			fmt.Fprintf(&b, "- `%s`\n", id)
		}
		b.WriteString("\n")
	}
	return b.String()
}
