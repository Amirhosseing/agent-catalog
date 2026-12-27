// Package catalog defines the persistent agent/MCP/skills catalog model,
// deterministic storage, importers and export.
package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// Schema is the catalog file schema identifier.
	Schema = "agent-catalog/v1"
	// KindAgent, KindMCP and KindSkill are the catalog entity kinds.
	KindAgent = "agent"
	KindMCP   = "mcp"
	KindSkill = "skill"
)

// Catalog is the persisted registry of agents, MCP servers and skills.
type Catalog struct {
	Schema      string         `json:"schema"`
	GeneratedAt string         `json:"generated_at,omitempty"`
	UpdatedAt   string         `json:"updated_at,omitempty"`
	Sources     []SourceRecord `json:"sources,omitempty"`
	Agents      []Agent        `json:"agents"`
	MCPServers  []MCPServer    `json:"mcp_servers"`
	Skills      []Skill        `json:"skills"`
}

// SourceRecord records one imported artifact and its digest.
type SourceRecord struct {
	Kind       string `json:"kind"` // mcpmap | aig | agent-preflight | agentir | cyclonedx | federated
	Path       string `json:"path,omitempty"`
	Label      string `json:"label,omitempty"` // federation label (kind "federated" only)
	ImportedAt string `json:"imported_at,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

// Observation is catalog-level provenance: where an entry was seen.
type Observation struct {
	Source     string `json:"source"` // mcpmap | aig | agent-preflight | manual
	Ref        string `json:"ref,omitempty"`
	URL        string `json:"url,omitempty"`
	State      string `json:"state,omitempty"`
	Engagement string `json:"engagement,omitempty"`
	ObservedAt string `json:"first_seen,omitempty"`
	LastSeen   string `json:"last_seen,omitempty"`
}

// Attestation is a manual ownership annotation with an optional expiry date.
// It is additive metadata: imported entries keep their provenance and the
// annotation records who attested the entry and until when.
type Attestation struct {
	Owner     string `json:"owner,omitempty"`
	Expires   string `json:"expires,omitempty"` // YYYY-MM-DD (UTC, valid through the end of that day)
	Note      string `json:"note,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"` // RFC3339
}

// Agent is one cataloged agent (coding-agent config, manifest or external A2A agent).
type Agent struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Kind            string         `json:"kind,omitempty"` // coding-agent | a2a | manifest | unknown
	Provider        string         `json:"provider,omitempty"`
	Owner           string         `json:"owner,omitempty"`
	Harness         string         `json:"harness,omitempty"`
	Environment     string         `json:"environment,omitempty"`
	URL             string         `json:"url,omitempty"`
	InternetExposed bool           `json:"internet_exposed,omitempty"`
	Source          string         `json:"source,omitempty"`
	MCPServers      []string       `json:"mcp_servers,omitempty"`
	Skills          []string       `json:"skills,omitempty"`
	Credentials     []string       `json:"credentials,omitempty"`
	Findings        []FindingRef   `json:"findings,omitempty"`
	Attributes      map[string]any `json:"attributes,omitempty"`
	Attestation     *Attestation   `json:"attestation,omitempty"`
	FirstSeen       string         `json:"first_seen,omitempty"`
	LastSeen        string         `json:"last_seen,omitempty"`
	Observations    []Observation  `json:"observations,omitempty"`
}

// MCPServer is one cataloged MCP server (local config, graph node or external endpoint).
type MCPServer struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Transport       string         `json:"transport,omitempty"` // stdio | http | sse | streamable | unknown
	URL             string         `json:"url,omitempty"`
	Command         string         `json:"command,omitempty"`
	Args            []string       `json:"args,omitempty"`
	Auth            string         `json:"auth,omitempty"` // none | required | unauthenticated | oauth | bearer | ...
	Owner           string         `json:"owner,omitempty"`
	Provider        string         `json:"provider,omitempty"`
	Environment     string         `json:"environment,omitempty"`
	State           string         `json:"state,omitempty"`
	InternetExposed bool           `json:"internet_exposed,omitempty"`
	ServerName      string         `json:"server_name,omitempty"`
	ServerVersion   string         `json:"server_version,omitempty"`
	ProtocolVersion string         `json:"protocol_version,omitempty"`
	Harness         string         `json:"harness,omitempty"`
	OwnerAgent      string         `json:"owner_agent,omitempty"`
	Tools           []Tool         `json:"tools,omitempty"`
	Findings        []FindingRef   `json:"findings,omitempty"`
	Source          string         `json:"source,omitempty"`
	Attributes      map[string]any `json:"attributes,omitempty"`
	Attestation     *Attestation   `json:"attestation,omitempty"`
	FirstSeen       string         `json:"first_seen,omitempty"`
	LastSeen        string         `json:"last_seen,omitempty"`
	Observations    []Observation  `json:"observations,omitempty"`
}

// Tool is one MCP tool discovered in configuration, graph or external inventory.
type Tool struct {
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	ReadOnlyHint    *bool  `json:"read_only_hint,omitempty"`
	DestructiveHint *bool  `json:"destructive_hint,omitempty"`
	Write           bool   `json:"write,omitempty"`
	Sensitive       bool   `json:"sensitive,omitempty"`
}

// Skill is one cataloged skill (A2A agent-card skill or skill declaration in an export).
type Skill struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Description  string         `json:"description,omitempty"`
	Kind         string         `json:"kind,omitempty"` // a2a | skill | skillmd
	Owner        string         `json:"owner,omitempty"`
	Provider     string         `json:"provider,omitempty"`
	Environment  string         `json:"environment,omitempty"`
	AgentID      string         `json:"agent_id,omitempty"`
	AgentName    string         `json:"agent_name,omitempty"`
	Tags         []string       `json:"tags,omitempty"`
	Examples     []string       `json:"examples,omitempty"`
	InputModes   []string       `json:"input_modes,omitempty"`
	OutputModes  []string       `json:"output_modes,omitempty"`
	Source       string         `json:"source,omitempty"`
	Attributes   map[string]any `json:"attributes,omitempty"`
	Attestation  *Attestation   `json:"attestation,omitempty"`
	Observations []Observation  `json:"observations,omitempty"`
}

// FindingRef links a catalog entry to a finding from an imported tool.
type FindingRef struct {
	Source   string `json:"source"` // mcpmap | aig | agent-preflight
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity,omitempty"`
	Title    string `json:"title,omitempty"`
	ID       string `json:"id,omitempty"`
}

var keepIdentRe = regexp.MustCompile(`[^a-z0-9._:/@-]+`)

// NormalizeKey produces a stable lowercase key fragment for IDs.
func NormalizeKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = keepIdentRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "unnamed"
	}
	if len(s) > 120 {
		sum := sha256.Sum256([]byte(s))
		s = s[:96] + "-" + hex.EncodeToString(sum[:4])
	}
	return s
}

// ShortHash returns 8 hex chars of sha256(s).
func ShortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// MCPServerID builds a deterministic MCP server ID. With an explicit external
// URL the URL is the identity (origin-host + path), so the same endpoint seen
// by MCPMap and by a local config or graph node lands on one catalog entry.
func MCPServerID(url, name, harness string) string {
	if u := normalizeURL(url); u != "" {
		return "mcp:" + NormalizeKey(u)
	}
	if strings.TrimSpace(harness) != "" {
		return "mcp:" + NormalizeKey(harness) + "/" + NormalizeKey(name)
	}
	return "mcp:" + NormalizeKey(name)
}

// AgentID builds a deterministic agent ID. Any agent with an explicit URL
// (for example an external A2A agent card or a manifest-recorded endpoint)
// uses the URL as its identity, so the same agent seen by MCPMap and an AIG
// snapshot lands on one entry. Agents without a URL use kind/name.
func AgentID(kind, name, url string) string {
	if u := normalizeURL(url); u != "" {
		return "agent:" + NormalizeKey(u)
	}
	if strings.TrimSpace(kind) != "" && strings.TrimSpace(kind) != "a2a" {
		return "agent:" + NormalizeKey(kind) + "/" + NormalizeKey(name)
	}
	return "agent:" + NormalizeKey(name)
}

// SkillID builds a deterministic skill ID scoped by owner (agent or server)
// when known, otherwise a global name. Explicit names never collide.
func SkillID(kind, owner, name string) string {
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return "skill:" + NormalizeKey(name)
	}
	return "skill:" + NormalizeKey(owner) + "/" + NormalizeKey(name)
}

// New returns an empty catalog with the current schema.
func New() *Catalog {
	return &Catalog{Schema: Schema, Agents: []Agent{}, MCPServers: []MCPServer{}, Skills: []Skill{}}
}

// Normalize sorts collections, fills IDs and deduplicates. It is idempotent.
func (c *Catalog) Normalize() {
	if c.Schema == "" {
		c.Schema = Schema
	}
	if c.Agents == nil {
		c.Agents = []Agent{}
	}
	if c.MCPServers == nil {
		c.MCPServers = []MCPServer{}
	}
	if c.Skills == nil {
		c.Skills = []Skill{}
	}
	for i := range c.Agents {
		a := &c.Agents[i]
		if a.ID == "" {
			a.ID = AgentID(a.Kind, a.Name, a.URL)
		}
		a.MCPServers = uniqueSorted(a.MCPServers)
		a.Skills = uniqueSorted(a.Skills)
		a.Credentials = uniqueSorted(a.Credentials)
		a.Findings = sortFindings(a.Findings)
		a.Observations = sortObservations(a.Observations)
	}
	for i := range c.MCPServers {
		m := &c.MCPServers[i]
		if m.ID == "" {
			m.ID = MCPServerID(m.URL, m.Name, m.Harness)
		}
		m.Args = uniqueSorted(m.Args)
		m.Findings = sortFindings(m.Findings)
		m.Observations = sortObservations(m.Observations)
		m.Tools = sortTools(m.Tools)
	}
	for i := range c.Skills {
		s := &c.Skills[i]
		if s.ID == "" {
			s.ID = SkillID(s.Kind, s.Owner, s.Name)
		}
		s.Tags = uniqueSorted(s.Tags)
		s.Examples = uniqueSorted(s.Examples)
		s.InputModes = uniqueSorted(s.InputModes)
		s.OutputModes = uniqueSorted(s.OutputModes)
		s.Observations = sortObservations(s.Observations)
	}
	sort.SliceStable(c.Agents, func(i, j int) bool { return c.Agents[i].ID < c.Agents[j].ID })
	sort.SliceStable(c.MCPServers, func(i, j int) bool { return c.MCPServers[i].ID < c.MCPServers[j].ID })
	sort.SliceStable(c.Skills, func(i, j int) bool { return c.Skills[i].ID < c.Skills[j].ID })
	c.Sources = sortSources(c.Sources)
}

// Summary aggregates catalog counts.
type Summary struct {
	Agents          int            `json:"agents"`
	MCPServers      int            `json:"mcp_servers"`
	Skills          int            `json:"skills"`
	AgentsBySource  map[string]int `json:"agents_by_source"`
	MCPBySource     map[string]int `json:"mcp_servers_by_source"`
	SkillsBySource  map[string]int `json:"skills_by_source"`
	Findings        int            `json:"findings"`
	InternetExposed int            `json:"internet_exposed"`
	Attested        int            `json:"attested"`
	Expired         int            `json:"expired"`
}

// Summary computes counts by kind and primary source, using the current UTC
// time to classify expired attestations.
func (c *Catalog) Summary() Summary {
	return c.SummaryAt(time.Now())
}

// SummaryAt is Summary with an explicit reference time for attestation expiry.
func (c *Catalog) SummaryAt(now time.Time) Summary {
	if now.IsZero() {
		now = time.Now()
	}
	today := now.UTC().Format("2006-01-02")
	s := Summary{Agents: len(c.Agents), MCPServers: len(c.MCPServers), Skills: len(c.Skills),
		AgentsBySource: map[string]int{}, MCPBySource: map[string]int{}, SkillsBySource: map[string]int{}}
	countAttestation := func(a *Attestation) {
		if a == nil || (a.Owner == "" && a.Expires == "" && a.Note == "") {
			return
		}
		s.Attested++
		if a.Expires != "" && a.Expires < today {
			s.Expired++
		}
	}
	for _, a := range c.Agents {
		s.AgentsBySource[primarySource(a.Source, a.Observations)]++
		s.Findings += len(a.Findings)
		if a.InternetExposed {
			s.InternetExposed++
		}
		countAttestation(a.Attestation)
	}
	for _, m := range c.MCPServers {
		s.MCPBySource[primarySource(m.Source, m.Observations)]++
		s.Findings += len(m.Findings)
		if m.InternetExposed {
			s.InternetExposed++
		}
		countAttestation(m.Attestation)
	}
	for _, k := range c.Skills {
		s.SkillsBySource[primarySource(k.Source, k.Observations)]++
		countAttestation(k.Attestation)
	}
	return s
}

func primarySource(src string, obs []Observation) string {
	if src != "" {
		return src
	}
	if len(obs) > 0 && obs[0].Source != "" {
		return obs[0].Source
	}
	return "unknown"
}

func uniqueSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func sortTools(in []Tool) []Tool {
	if len(in) == 0 {
		return nil
	}
	byName := map[string]Tool{}
	for _, t := range in {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		t.Name = name
		existing, ok := byName[name]
		if !ok || (existing.Description == "" && t.Description != "") || (existing.ReadOnlyHint == nil && t.ReadOnlyHint != nil) || (existing.DestructiveHint == nil && t.DestructiveHint != nil) {
			if ok {
				if t.Description == "" {
					t.Description = existing.Description
				}
				if t.ReadOnlyHint == nil {
					t.ReadOnlyHint = existing.ReadOnlyHint
				}
				if t.DestructiveHint == nil {
					t.DestructiveHint = existing.DestructiveHint
				}
				t.Write = t.Write || existing.Write
				t.Sensitive = t.Sensitive || existing.Sensitive
			}
			byName[name] = t
		}
	}
	out := make([]Tool, 0, len(byName))
	for _, t := range byName {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func findingKey(f FindingRef) string {
	return f.Source + "|" + f.RuleID + "|" + f.ID + "|" + f.Severity + "|" + f.Title
}

func sortFindings(in []FindingRef) []FindingRef {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []FindingRef
	for _, f := range in {
		k := findingKey(f)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		if out[i].Severity != out[j].Severity {
			return out[i].Severity < out[j].Severity
		}
		return findingKey(out[i]) < findingKey(out[j])
	})
	return out
}

func sortObservations(in []Observation) []Observation {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []Observation
	for _, o := range in {
		k := o.Source + "|" + o.Ref + "|" + o.URL + "|" + o.Engagement + "|" + o.ObservedAt
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Ref != b.Ref {
			return a.Ref < b.Ref
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		return a.ObservedAt < b.ObservedAt
	})
	return out
}

func sortSources(in []SourceRecord) []SourceRecord {
	sort.SliceStable(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.SHA256 < b.SHA256
	})
	return in
}

func normalizeURL(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return ""
	}
	return strings.ToLower(strings.TrimRight(u, "/"))
}

func mergeTime(first, last string) (string, string) {
	if first == "" {
		first = last
	}
	if first == "" {
		return last, last
	}
	if last == "" {
		return first, first
	}
	if last < first {
		return last, first
	}
	return first, last
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// Validate checks basic catalog invariants.
func (c *Catalog) Validate() error {
	if c.Schema != Schema {
		return fmt.Errorf("unsupported catalog schema %q (want %q)", c.Schema, Schema)
	}
	seen := map[string]bool{}
	for _, a := range c.Agents {
		if a.ID == "" {
			return fmt.Errorf("agent entry missing id")
		}
		if seen[a.ID] {
			return fmt.Errorf("duplicate agent id %q", a.ID)
		}
		seen[a.ID] = true
	}
	seen = map[string]bool{}
	for _, m := range c.MCPServers {
		if m.ID == "" {
			return fmt.Errorf("mcp server entry missing id")
		}
		if seen[m.ID] {
			return fmt.Errorf("duplicate mcp server id %q", m.ID)
		}
		seen[m.ID] = true
	}
	seen = map[string]bool{}
	for _, s := range c.Skills {
		if s.ID == "" {
			return fmt.Errorf("skill entry missing id")
		}
		if seen[s.ID] {
			return fmt.Errorf("duplicate skill id %q", s.ID)
		}
		seen[s.ID] = true
	}
	return nil
}
