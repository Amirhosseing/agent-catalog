package catalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Load reads a catalog JSON file. A missing file returns an empty catalog and
// os.ErrNotExist wrapped so callers can distinguish a new catalog.
func Load(path string) (*Catalog, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Catalog
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse catalog %s: %w", path, err)
	}
	if c.Schema == "" {
		c.Schema = Schema
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("catalog %s: %w", path, err)
	}
	return &c, nil
}

// LoadOrNew loads an existing catalog or returns an empty one when the file
// does not exist. Other errors (permission, corruption) are returned.
func LoadOrNew(path string) (*Catalog, error) {
	c, err := Load(path)
	if err == nil {
		return c, nil
	}
	if os.IsNotExist(err) {
		return New(), nil
	}
	return nil, err
}

// LoadBytes parses catalog JSON held in memory.
func LoadBytes(data []byte) (*Catalog, error) {
	var c Catalog
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse catalog: %w", err)
	}
	if c.Schema == "" {
		c.Schema = Schema
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Marshal renders the catalog as deterministic pretty JSON.
func Marshal(c *Catalog) ([]byte, error) {
	c.Normalize()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Save writes the catalog atomically (temp file + rename).
func Save(c *Catalog, path string) error {
	b, err := Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// MergeStats reports what an import changed.
type MergeStats struct {
	AgentsAdded     int `json:"agents_added"`
	AgentsUpdated   int `json:"agents_updated"`
	MCPAdded        int `json:"mcp_added"`
	MCPUpdated      int `json:"mcp_updated"`
	SkillsAdded     int `json:"skills_added"`
	SkillsUpdated   int `json:"skills_updated"`
	FindingsAdded   int `json:"findings_added"`
	ToolsAdded      int `json:"tools_added"`
	SourcesRecorded int `json:"sources_recorded"`
}

// MergeAgent upserts an agent into the catalog.
func (c *Catalog) MergeAgent(a Agent) (added bool, stats *MergeStats) {
	c.Normalize()
	if a.ID == "" {
		a.ID = AgentID(a.Kind, a.Name, a.URL)
	}
	for i := range c.Agents {
		if c.Agents[i].ID != a.ID {
			continue
		}
		dst := &c.Agents[i]
		return false, mergeAgent(dst, a)
	}
	a.FirstSeen, a.LastSeen = mergeTime(a.FirstSeen, a.LastSeen)
	if a.Source == "" {
		a.Source = srcOf(a.Observations)
	}
	c.Agents = append(c.Agents, a)
	c.Normalize()
	return true, nil
}

func mergeAgent(dst *Agent, src Agent) *MergeStats {
	st := &MergeStats{}
	if dst.Name == "" {
		dst.Name = src.Name
		dst.AgentsUpdatedField(&st.AgentsUpdated)
	}
	fillStr(&dst.Kind, src.Kind, &st.AgentsUpdated)
	fillStr(&dst.Provider, src.Provider, &st.AgentsUpdated)
	fillStr(&dst.Owner, src.Owner, &st.AgentsUpdated)
	fillStr(&dst.Harness, src.Harness, &st.AgentsUpdated)
	fillStr(&dst.Environment, src.Environment, &st.AgentsUpdated)
	fillStr(&dst.URL, src.URL, &st.AgentsUpdated)
	fillStr(&dst.Source, src.Source, &st.AgentsUpdated)
	if src.InternetExposed && !dst.InternetExposed {
		dst.InternetExposed = true
		st.AgentsUpdated++
	}
	before := len(dst.MCPServers)
	dst.MCPServers = uniqueSorted(append(dst.MCPServers, src.MCPServers...))
	if len(dst.MCPServers) != before {
		st.AgentsUpdated++
	}
	before = len(dst.Skills)
	dst.Skills = uniqueSorted(append(dst.Skills, src.Skills...))
	if len(dst.Skills) != before {
		st.AgentsUpdated++
	}
	before = len(dst.Credentials)
	dst.Credentials = uniqueSorted(append(dst.Credentials, src.Credentials...))
	if len(dst.Credentials) != before {
		st.AgentsUpdated++
	}
	beforeF := len(dst.Findings)
	dst.Findings = sortFindings(append(dst.Findings, src.Findings...))
	if len(dst.Findings) > beforeF {
		st.FindingsAdded += len(dst.Findings) - beforeF
		st.AgentsUpdated++
	}
	beforeO := len(dst.Observations)
	dst.Observations = sortObservations(append(dst.Observations, src.Observations...))
	if len(dst.Observations) > beforeO {
		st.AgentsUpdated++
	}
	mergeAttrs(&dst.Attributes, src.Attributes, &st.AgentsUpdated)
	if dst.Attestation == nil && src.Attestation != nil {
		att := *src.Attestation
		dst.Attestation = &att
		st.AgentsUpdated++
	}
	dst.FirstSeen, dst.LastSeen = mergeTime(firstNonEmpty(dst.FirstSeen, dst.LastSeen), firstNonEmpty(src.LastSeen, src.FirstSeen))
	return st
}

// mergeAttrs fills missing attributes and unions the federated_from list.
// Existing attributes always win, so re-imports and re-federation are
// idempotent; federated_from is the only list merged across sources.
func mergeAttrs(dst *map[string]any, src map[string]any, changed *int) {
	if src == nil {
		return
	}
	if *dst == nil {
		*dst = map[string]any{}
	}
	for k, v := range src {
		if v == nil {
			continue
		}
		existing, exists := (*dst)[k]
		if !exists {
			(*dst)[k] = v
			*changed++
			continue
		}
		if k == "federated_from" {
			before := uniqueSorted(labelsOf(existing))
			merged := append([]string{}, before...)
			for _, l := range labelsOf(v) {
				merged = appendLabel(merged, l)
			}
			if len(merged) > len(before) {
				(*dst)[k] = merged
				*changed++
			}
		}
	}
}

func labelsOf(v any) []string {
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
	case string:
		if x != "" {
			return []string{x}
		}
	}
	return nil
}

func (a *Agent) AgentsUpdatedField(n *int) { *n++ }

// MergeMCPServer upserts an MCP server into the catalog.
func (c *Catalog) MergeMCPServer(m MCPServer) (added bool, stats *MergeStats) {
	c.Normalize()
	if m.ID == "" {
		m.ID = MCPServerID(m.URL, m.Name, m.Harness)
	}
	for i := range c.MCPServers {
		if c.MCPServers[i].ID != m.ID {
			continue
		}
		return false, mergeMCP(&c.MCPServers[i], m)
	}
	m.FirstSeen, m.LastSeen = mergeTime(m.FirstSeen, m.LastSeen)
	if m.Source == "" {
		m.Source = srcOf(m.Observations)
	}
	c.MCPServers = append(c.MCPServers, m)
	c.Normalize()
	return true, nil
}

func mergeMCP(dst *MCPServer, src MCPServer) *MergeStats {
	st := &MergeStats{}
	if dst.Name == "" || (dst.Name == dst.ID && src.Name != "") {
		if src.Name != "" && dst.Name != src.Name {
			dst.Name = src.Name
			st.MCPUpdated++
		}
	}
	fillStr(&dst.Transport, src.Transport, &st.MCPUpdated)
	fillStr(&dst.URL, src.URL, &st.MCPUpdated)
	fillStr(&dst.Command, src.Command, &st.MCPUpdated)
	fillStr(&dst.Auth, src.Auth, &st.MCPUpdated)
	fillStr(&dst.Owner, src.Owner, &st.MCPUpdated)
	fillStr(&dst.Provider, src.Provider, &st.MCPUpdated)
	fillStr(&dst.Environment, src.Environment, &st.MCPUpdated)
	fillStr(&dst.ServerName, src.ServerName, &st.MCPUpdated)
	fillStr(&dst.ServerVersion, src.ServerVersion, &st.MCPUpdated)
	fillStr(&dst.ProtocolVersion, src.ProtocolVersion, &st.MCPUpdated)
	fillStr(&dst.Harness, src.Harness, &st.MCPUpdated)
	fillStr(&dst.OwnerAgent, src.OwnerAgent, &st.MCPUpdated)
	fillStr(&dst.Source, src.Source, &st.MCPUpdated)
	// State/exposure come from the most specific observation: reachable
	// external observation beats candidate/passive.
	if src.State != "" && (dst.State == "" || src.State == "reachable") {
		if dst.State != src.State {
			dst.State = src.State
			st.MCPUpdated++
		}
	}
	if src.InternetExposed && !dst.InternetExposed {
		dst.InternetExposed = true
		st.MCPUpdated++
	}
	if len(src.Args) > 0 {
		before := len(dst.Args)
		dst.Args = uniqueSorted(append(dst.Args, src.Args...))
		if len(dst.Args) != before {
			st.MCPUpdated++
		}
	}
	beforeT := len(dst.Tools)
	dst.Tools = sortTools(append(dst.Tools, src.Tools...))
	if len(dst.Tools) > beforeT {
		st.ToolsAdded += len(dst.Tools) - beforeT
		st.MCPUpdated++
	}
	beforeF := len(dst.Findings)
	dst.Findings = sortFindings(append(dst.Findings, src.Findings...))
	if len(dst.Findings) > beforeF {
		st.FindingsAdded += len(dst.Findings) - beforeF
		st.MCPUpdated++
	}
	beforeO := len(dst.Observations)
	dst.Observations = sortObservations(append(dst.Observations, src.Observations...))
	if len(dst.Observations) > beforeO {
		st.MCPUpdated++
	}
	mergeAttrs(&dst.Attributes, src.Attributes, &st.MCPUpdated)
	if dst.Attestation == nil && src.Attestation != nil {
		att := *src.Attestation
		dst.Attestation = &att
		st.MCPUpdated++
	}
	dst.FirstSeen, dst.LastSeen = mergeTime(firstNonEmpty(dst.FirstSeen, dst.LastSeen), firstNonEmpty(src.LastSeen, src.FirstSeen))
	return st
}

// MergeSkill upserts a skill into the catalog.
func (c *Catalog) MergeSkill(s Skill) (added bool, stats *MergeStats) {
	c.Normalize()
	if s.ID == "" {
		s.ID = SkillID(s.Kind, s.Owner, s.Name)
	}
	for i := range c.Skills {
		if c.Skills[i].ID != s.ID {
			continue
		}
		return false, mergeSkill(&c.Skills[i], s)
	}
	if s.Source == "" {
		s.Source = srcOf(s.Observations)
	}
	c.Skills = append(c.Skills, s)
	c.Normalize()
	return true, nil
}

func mergeSkill(dst *Skill, src Skill) *MergeStats {
	st := &MergeStats{}
	fillStr(&dst.Description, src.Description, &st.SkillsUpdated)
	fillStr(&dst.Kind, src.Kind, &st.SkillsUpdated)
	fillStr(&dst.Owner, src.Owner, &st.SkillsUpdated)
	fillStr(&dst.Provider, src.Provider, &st.SkillsUpdated)
	fillStr(&dst.Environment, src.Environment, &st.SkillsUpdated)
	fillStr(&dst.AgentID, src.AgentID, &st.SkillsUpdated)
	fillStr(&dst.AgentName, src.AgentName, &st.SkillsUpdated)
	fillStr(&dst.Source, src.Source, &st.SkillsUpdated)
	for _, pair := range []struct {
		dst *[]string
		src []string
	}{
		{&dst.Tags, src.Tags}, {&dst.Examples, src.Examples}, {&dst.InputModes, src.InputModes}, {&dst.OutputModes, src.OutputModes},
	} {
		before := len(*pair.dst)
		*pair.dst = uniqueSorted(append(*pair.dst, pair.src...))
		if len(*pair.dst) != before {
			st.SkillsUpdated++
		}
	}
	beforeO := len(dst.Observations)
	dst.Observations = sortObservations(append(dst.Observations, src.Observations...))
	if len(dst.Observations) > beforeO {
		st.SkillsUpdated++
	}
	mergeAttrs(&dst.Attributes, src.Attributes, &st.SkillsUpdated)
	if dst.Attestation == nil && src.Attestation != nil {
		att := *src.Attestation
		dst.Attestation = &att
		st.SkillsUpdated++
	}
	return st
}

// AddSource records an imported artifact (deduplicated by kind+path+sha).
func (c *Catalog) AddSource(rec SourceRecord) bool {
	for _, s := range c.Sources {
		if s.Kind == rec.Kind && s.Path == rec.Path && s.SHA256 == rec.SHA256 {
			return false
		}
	}
	c.Sources = append(c.Sources, rec)
	return true
}

func fillStr(dst *string, src string, changed *int) {
	if strings.TrimSpace(*dst) == "" && strings.TrimSpace(src) != "" {
		*dst = src
		*changed++
	}
}

func srcOf(obs []Observation) string {
	for _, o := range obs {
		if o.Source != "" {
			return o.Source
		}
	}
	return ""
}

func (s *MergeStats) add(o *MergeStats) {
	if s == nil || o == nil {
		return
	}
	s.AgentsAdded += o.AgentsAdded
	s.AgentsUpdated += o.AgentsUpdated
	s.MCPAdded += o.MCPAdded
	s.MCPUpdated += o.MCPUpdated
	s.SkillsAdded += o.SkillsAdded
	s.SkillsUpdated += o.SkillsUpdated
	s.FindingsAdded += o.FindingsAdded
	s.ToolsAdded += o.ToolsAdded
	s.SourcesRecorded += o.SourcesRecorded
}

// Query filters catalog entries. Empty fields match everything.
type Query struct {
	Kind          string // agent | mcp | skill ("" = all)
	Text          string // substring over id, name, url, owner, tools, skills
	Source        string // mcpmap | aig | agent-preflight | manual | agentir
	Tag           string
	Owner         string
	Environment   string
	Exposed       bool
	State         string
	Severity      string
	Expired       bool      // only entries whose attestation expiry date is before Now (UTC date)
	ExpiresBefore string    // only entries whose attestation expires on or before this YYYY-MM-DD date
	Now           time.Time `json:"-"` // reference time for Expired (zero = time.Now())
	Limit         int
}

// QueryResult is the filtered view returned by Query.
type QueryResult struct {
	Query      Query       `json:"query"`
	Agents     []Agent     `json:"agents,omitempty"`
	MCPServers []MCPServer `json:"mcp_servers,omitempty"`
	Skills     []Skill     `json:"skills,omitempty"`
}

// Search returns catalog entries matching the query.
func (c *Catalog) Search(q Query) QueryResult {
	res := QueryResult{Query: q}
	text := strings.ToLower(strings.TrimSpace(q.Text))
	match := func(parts ...string) bool {
		if text == "" {
			return true
		}
		for _, p := range parts {
			if strings.Contains(strings.ToLower(p), text) {
				return true
			}
		}
		return false
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 1000
	}
	now := q.Now
	if now.IsZero() {
		now = time.Now()
	}
	expiresBefore := strings.TrimSpace(q.ExpiresBefore)
	if expiresBefore != "" && ValidateDate(expiresBefore) != nil {
		// An unparseable date cannot match any attestation expiry.
		return res
	}
	attMatch := func(att *Attestation) bool {
		if q.Expired && !IsExpired(att, now) {
			return false
		}
		if expiresBefore != "" {
			if att == nil || strings.TrimSpace(att.Expires) == "" || att.Expires > expiresBefore {
				return false
			}
		}
		return true
	}
	ownerMatch := func(owner string, att *Attestation, aliases ...string) bool {
		if q.Owner == "" {
			return true
		}
		if strings.EqualFold(owner, q.Owner) {
			return true
		}
		if att != nil && strings.EqualFold(att.Owner, q.Owner) {
			return true
		}
		for _, a := range aliases {
			if strings.EqualFold(a, q.Owner) {
				return true
			}
		}
		return false
	}
	wantKind := strings.ToLower(strings.TrimSpace(q.Kind))
	if wantKind == "" || wantKind == KindAgent {
		for _, a := range c.Agents {
			if q.Source != "" && !hasSource(a.Source, a.Observations, q.Source) {
				continue
			}
			if !ownerMatch(a.Owner, a.Attestation) {
				continue
			}
			if q.Environment != "" && !strings.EqualFold(a.Environment, q.Environment) {
				continue
			}
			if q.Exposed && !a.InternetExposed {
				continue
			}
			if q.Severity != "" && !hasFindingSeverity(a.Findings, q.Severity) {
				continue
			}
			if q.Tag != "" && !containsFold(a.Skills, q.Tag) {
				continue
			}
			if !attMatch(a.Attestation) {
				continue
			}
			if !match(a.ID, a.Name, a.URL, a.Owner, a.Harness, strings.Join(a.Skills, " "), strings.Join(a.MCPServers, " ")) {
				continue
			}
			if len(res.Agents) < limit {
				res.Agents = append(res.Agents, a)
			}
		}
	}
	if wantKind == "" || wantKind == KindMCP || wantKind == "mcp_server" || wantKind == "mcpserver" {
		for _, m := range c.MCPServers {
			if q.Source != "" && !hasSource(m.Source, m.Observations, q.Source) {
				continue
			}
			if !ownerMatch(m.Owner, m.Attestation) {
				continue
			}
			if q.Environment != "" && !strings.EqualFold(m.Environment, q.Environment) {
				continue
			}
			if q.Exposed && !m.InternetExposed {
				continue
			}
			if q.State != "" && !strings.EqualFold(m.State, q.State) {
				continue
			}
			if q.Severity != "" && !hasFindingSeverity(m.Findings, q.Severity) {
				continue
			}
			toolNames := make([]string, 0, len(m.Tools))
			for _, t := range m.Tools {
				toolNames = append(toolNames, t.Name)
			}
			if q.Tag != "" && !containsFold(toolNames, q.Tag) && !strings.EqualFold(m.Name, q.Tag) {
				continue
			}
			if !attMatch(m.Attestation) {
				continue
			}
			if !match(m.ID, m.Name, m.URL, m.Owner, m.Command, m.ServerName, strings.Join(toolNames, " ")) {
				continue
			}
			if len(res.MCPServers) < limit {
				res.MCPServers = append(res.MCPServers, m)
			}
		}
	}
	if wantKind == "" || wantKind == KindSkill {
		for _, s := range c.Skills {
			if q.Source != "" && !hasSource(s.Source, s.Observations, q.Source) {
				continue
			}
			if !ownerMatch(s.Owner, s.Attestation, s.AgentName) {
				continue
			}
			if q.Environment != "" && !strings.EqualFold(s.Environment, q.Environment) {
				continue
			}
			if q.Tag != "" && !slicesContain(s.Tags, q.Tag) && !strings.EqualFold(s.Kind, q.Tag) {
				continue
			}
			if !attMatch(s.Attestation) {
				continue
			}
			if !match(s.ID, s.Name, s.Description, s.AgentName, strings.Join(s.Tags, " ")) {
				continue
			}
			if len(res.Skills) < limit {
				res.Skills = append(res.Skills, s)
			}
		}
	}
	return res
}

func hasSource(src string, obs []Observation, want string) bool {
	if strings.EqualFold(strings.TrimSpace(src), want) {
		return true
	}
	for _, o := range obs {
		if strings.EqualFold(o.Source, want) {
			return true
		}
	}
	return false
}

func hasFindingSeverity(list []FindingRef, want string) bool {
	for _, f := range list {
		if strings.EqualFold(f.Severity, want) {
			return true
		}
	}
	return false
}

func containsFold(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

func slicesContain(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(s, strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

// SortExport provides sorted deterministic slices for export rendering.
func SortedFindingRules(fs []FindingRef) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range fs {
		k := f.Source + ":" + f.RuleID
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
