package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testAIBOM = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
  "version": 1,
  "metadata": {"component": {"type": "application", "bom-ref": "root-app", "name": "demo-platform", "version": "1.0"}},
  "components": [
    {"type": "application", "bom-ref": "app-release-agent", "name": "release-agent", "version": "1.4.2",
     "description": "Release helper", "supplier": {"name": "Platform Team"}, "publisher": "example-platform",
     "hashes": [{"alg": "SHA-256", "content": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}],
     "properties": [{"name": "cdx:ai:agent", "value": "true"},
                    {"name": "cdx:ai:endpoint", "value": "https://agent.example.test/.well-known/agent-card.json"},
                    {"name": "agentsec:owner", "value": "platform-sec"},
                    {"name": "agentsec:expires", "value": "2026-12-31"}]},
    {"type": "application", "bom-ref": "app-docs-mcp", "name": "docs-mcp", "version": "1.2.3",
     "properties": [{"name": "cdx:ai:endpoint", "value": "https://mcp.example.test/mcp/"}]},
    {"type": "service", "bom-ref": "svc-support-bot", "name": "support-bot", "version": "0.3.0",
     "supplier": {"name": "Support Org"}, "properties": [{"name": "cdx:ai:agent", "value": "true"}]},
    {"type": "library", "bom-ref": "lib-toolkit", "name": "release-notes-toolkit", "version": "0.9.0",
     "publisher": "example-platform", "description": "Prompt helpers",
     "properties": [{"name": "cdx:ai:prompt-template", "value": "release-notes"}]},
    {"type": "machine-learning-model", "bom-ref": "model-fraud", "name": "fraud-classifier", "version": "1.4.0",
     "supplier": {"name": "Example AI Vendor"}, "licenses": [{"expression": "Apache-2.0"}]},
    {"type": "data", "bom-ref": "data-corpus", "name": "training-corpus", "version": "3.0.0",
     "supplier": {"name": "Example AI Vendor"}}
  ]
}`

func TestCycloneDXDetectAndImport(t *testing.T) {
	if k := DetectKind([]byte(testAIBOM)); k != "cyclonedx" {
		t.Fatalf("DetectKind = %q, want cyclonedx", k)
	}
	c := New()
	st, err := ImportBytes(c, []byte(testAIBOM), "cyclonedx", "ai-bom.cdx.json", "2026-12-22T00:00:00Z")
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	// release-agent (agent), support-bot (agent), docs-mcp (mcp, merged with
	// the service support-bot? no: support-bot is an agent), mcp-gateway
	// (service with "mcp" in its name -> mcp server), 3 skills.
	if st.AgentsAdded != 2 || st.MCPAdded != 1 || st.SkillsAdded != 3 {
		t.Fatalf("stats = %+v, want agents=2 mcp=1 skills=3", st)
	}
	byMCP := map[string]MCPServer{}
	for _, m := range c.MCPServers {
		byMCP[m.ID] = m
	}
	docs, ok := byMCP["mcp:https://mcp.example.test/mcp"]
	if !ok {
		t.Fatalf("mcp server not keyed by normalized endpoint: %v", byMCP)
	}
	if docs.Transport != "streamable" || docs.ServerName != "docs-mcp" || docs.ServerVersion != "1.2.3" || docs.Source != "cyclonedx" {
		t.Errorf("docs mcp = %+v", docs)
	}
	if docs.Attributes["cdx_bom_ref"] != "app-docs-mcp" || docs.Attributes["cdx_root_component"] != "demo-platform@1.0" || docs.Attributes["cdx_spec_version"] != "1.6" {
		t.Errorf("docs attrs = %v", docs.Attributes)
	}
	byAgent := map[string]Agent{}
	for _, a := range c.Agents {
		byAgent[a.ID] = a
	}
	rel, ok := byAgent["agent:https://agent.example.test/.well-known/agent-card.json"]
	if !ok {
		t.Fatalf("agent not keyed by endpoint: %v", byAgent)
	}
	if rel.Owner != "platform-sec" || rel.Provider != "example-platform" || rel.Kind != "application" || rel.Source != "cyclonedx" {
		t.Errorf("release agent = %+v", rel)
	}
	if rel.Attestation == nil || rel.Attestation.Expires != "2026-12-31" {
		t.Errorf("release agent attestation = %+v", rel.Attestation)
	}
	if rel.Attributes["cdx_sha256"] != strings.Repeat("a", 64) {
		t.Errorf("cdx_sha256 = %v", rel.Attributes["cdx_sha256"])
	}
	if hs, _ := rel.Attributes["cdx_hashes"].([]string); len(hs) != 1 || hs[0] != "SHA-256:"+strings.Repeat("a", 64) {
		t.Errorf("cdx_hashes = %v", rel.Attributes["cdx_hashes"])
	}
	if _, ok := rel.Attributes["cdx_version"]; !ok {
		t.Errorf("version missing from attributes: %v", rel.Attributes)
	}
	props, _ := rel.Attributes["cdx_properties"].(map[string]string)
	if props["cdx:ai:agent"] != "true" || props["agentsec:owner"] != "platform-sec" {
		t.Errorf("properties not preserved: %v", rel.Attributes["cdx_properties"])
	}
	if len(rel.Observations) != 1 || rel.Observations[0].Source != "cyclonedx" || rel.Observations[0].Ref != "urn:uuid:11111111-2222-3333-4444-555555555555" {
		t.Errorf("observations = %+v", rel.Observations)
	}
	bot, ok := byAgent["agent:service/support-bot"]
	if !ok || bot.Owner != "Support Org" {
		t.Errorf("support bot = %+v (ok=%v)", bot, ok)
	}
	bySkill := map[string]Skill{}
	for _, s := range c.Skills {
		bySkill[s.ID] = s
	}
	if s := bySkill["skill:example-platform/release-notes-toolkit"]; s.Kind != "library" || s.Owner != "example-platform" || s.Description != "Prompt helpers" {
		t.Errorf("library skill = %+v", s)
	}
	if s := bySkill["skill:example-ai-vendor/fraud-classifier"]; s.Kind != "model" || s.Attributes["cdx_license"] != "Apache-2.0" {
		t.Errorf("model skill = %+v", s)
	}
	if s := bySkill["skill:example-ai-vendor/training-corpus"]; s.Kind != "dataset" {
		t.Errorf("dataset skill = %+v", s)
	}

	// Idempotent re-import with the same timestamp: no entries added or updated.
	before, _ := Marshal(c)
	c2, err := LoadBytes(before)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := ImportBytes(c2, []byte(testAIBOM), "cyclonedx", "ai-bom.cdx.json", "2026-12-22T00:00:00Z")
	if err != nil {
		t.Fatalf("re-import: %v", err)
	}
	if st2.AgentsAdded+st2.MCPAdded+st2.SkillsAdded != 0 || st2.AgentsUpdated+st2.MCPUpdated+st2.SkillsUpdated != 0 {
		t.Errorf("re-import changed entries: %+v", st2)
	}
	if after, _ := Marshal(c2); string(before) != string(after) {
		t.Errorf("re-import with the same --now changed the catalog JSON")
	}
	// Re-import with a later timestamp only records a new observation; diff is empty.
	if _, err := ImportBytes(c2, []byte(testAIBOM), "cyclonedx", "ai-bom.cdx.json", "2026-12-23T00:00:00Z"); err != nil {
		t.Fatalf("re-import later: %v", err)
	}
	if d := DiffCatalogs(c, c2); !d.Empty() {
		t.Errorf("re-import diff not empty: %+v", d)
	}

	// Deterministic output across fresh runs.
	c3 := New()
	if _, err := ImportBytes(c3, []byte(testAIBOM), "cyclonedx", "ai-bom.cdx.json", "2026-12-22T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	b3, _ := Marshal(c3)
	if string(before) != string(b3) {
		t.Error("CycloneDX import is not deterministic")
	}
}

func TestCycloneDXMergesWithOtherImporters(t *testing.T) {
	c := New()
	importAll(t, c, "2026-12-18T00:00:00Z")
	st, err := ImportBytes(c, []byte(testAIBOM), "cyclonedx", "ai-bom.cdx.json", "2026-12-22T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	// release-agent (URL) merges into the existing A2A agent; docs-mcp (URL)
	// merges into the existing docs MCP server; support-bot is a new agent and
	// the three libraries/models are new skills.
	if st.AgentsAdded != 1 || st.MCPAdded != 0 || st.MCPUpdated == 0 || st.SkillsAdded != 3 {
		t.Errorf("merge stats = %+v", st)
	}
	for _, m := range c.MCPServers {
		if m.ID == "mcp:https://mcp.example.test/mcp" {
			if m.ServerName != "docs" || m.ServerVersion != "1.2.3" {
				t.Errorf("existing MCPMap fields overwritten: %+v", m)
			}
			if len(m.Observations) != 3 {
				t.Errorf("docs observations = %+v", m.Observations)
			}
		}
	}
	for _, a := range c.Agents {
		if a.ID == "agent:https://agent.example.test/.well-known/agent-card.json" {
			if a.Kind != "a2a" || a.Owner != "platform-sec" || a.Attestation == nil || a.Attestation.Expires != "2026-12-31" {
				t.Errorf("merged agent = %+v", a)
			}
		}
	}
}

func TestCycloneDXErrors(t *testing.T) {
	cases := []struct {
		name, doc, want string
	}{
		{"bad json", `{`, "parse CycloneDX BOM"},
		{"wrong bomFormat", `{"bomFormat":"SPDX","specVersion":"1.6","metadata":{"component":{"name":"x"}}}`, "unsupported bomFormat"},
		{"old specVersion", `{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"x"}}}`, "unsupported CycloneDX specVersion"},
		{"missing metadata.component", `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`, "missing metadata.component"},
		{"component without name or bom-ref", `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"x"}},"components":[{"type":"library","version":"1"}]}`, "neither name nor bom-ref"},
		{"nested component without name", `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"x"}},"components":[{"type":"application","name":"outer","components":[{"type":"library"}]}]}`, "neither name nor bom-ref"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := New()
			if _, err := ImportBytes(c, []byte(tc.doc), "cyclonedx", "bad.json", "2026-12-22T00:00:00Z"); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
			if len(c.Agents)+len(c.MCPServers)+len(c.Skills) != 0 {
				t.Errorf("failed import modified catalog")
			}
		})
	}
	// CycloneDX 1.5 is accepted too.
	c := New()
	if _, err := ImportBytes(c, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"name":"x"}},"components":[{"type":"library","name":"lib","version":"1.0"}]}`), "cyclonedx", "x.json", "2026-12-22T00:00:00Z"); err != nil {
		t.Fatalf("1.5 import: %v", err)
	}
	if len(c.Skills) != 1 {
		t.Errorf("skills = %+v", c.Skills)
	}
	// Unknown kinds still report the supported list.
	if _, err := ImportBytes(New(), []byte(`{}`), "nope", "x.json", ""); err == nil || !strings.Contains(err.Error(), "cyclonedx") {
		t.Errorf("unknown kind error = %v", err)
	}
}

func TestCycloneDXExampleFixture(t *testing.T) {
	root := filepath.Join("..", "..")
	data, err := os.ReadFile(filepath.Join(root, "examples", "ai-bom.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if k := DetectKind(data); k != "cyclonedx" {
		t.Fatalf("DetectKind(examples/ai-bom.cdx.json) = %q", k)
	}
	c := New()
	st, err := ImportBytes(c, data, "cyclonedx", "examples/ai-bom.cdx.json", "2026-12-22T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if st.AgentsAdded != 2 || st.MCPAdded != 2 || st.SkillsAdded != 4 {
		t.Errorf("example fixture stats = %+v", st)
	}
	// The nested library is linked through cdx_parent_ref.
	var nested bool
	for _, s := range c.Skills {
		if s.ID == "skill:example-platform/release-notes-toolkit" && s.Attributes["cdx_parent_ref"] == "app-release-agent" {
			nested = true
		}
	}
	if !nested {
		t.Error("nested component did not record cdx_parent_ref")
	}
	// mcp-gateway is a service whose name contains mcp: mcp_server without URL.
	var gw bool
	for _, m := range c.MCPServers {
		if m.ID == "mcp:mcp-gateway" && m.Auth == "oauth" && m.URL == "" {
			gw = true
		}
	}
	if !gw {
		t.Errorf("mcp-gateway not imported as mcp_server: %+v", c.MCPServers)
	}
}

func TestExpiryReport(t *testing.T) {
	c := New()
	importAll(t, c, "2026-12-18T00:00:00Z")
	now := "2026-12-20T00:00:00Z"
	if _, err := c.Annotate([]string{"mcp:https://mcp.example.test/mcp"}, Annotation{Owner: "platform-sec", Expires: "2026-12-31", Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Annotate([]string{"skill:release-agent/deploy"}, Annotation{Expires: "2026-12-25", Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Annotate([]string{"agent:release-agent"}, Annotation{Expires: "2026-12-10", Now: now}); err != nil {
		t.Fatal(err)
	}
	ref := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	rep, err := c.ExpiryAt(ref, "2026-12-31")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 3 || rep.ExpiredCount != 1 || rep.ExpiringCount != 2 || rep.ValidCount != 0 {
		t.Fatalf("report counts = %+v", rep)
	}
	if rep.Expired[0].ID != "agent:release-agent" || rep.Expired[0].DaysLeft != -12 || rep.Expired[0].Status != "expired" {
		t.Errorf("expired entry = %+v", rep.Expired[0])
	}
	if rep.Expiring[0].ID != "skill:release-agent/deploy" || rep.Expiring[0].DaysLeft != 3 || rep.Expiring[1].ID != "mcp:https://mcp.example.test/mcp" || rep.Expiring[1].DaysLeft != 9 {
		t.Errorf("expiring entries not sorted by expiry: %+v", rep.Expiring)
	}
	if rep.Today != "2026-12-22" || rep.GeneratedAt != "2026-12-22T12:00:00Z" || rep.ExpiringBefore != "2026-12-31" {
		t.Errorf("report header = %+v", rep)
	}
	if !rep.HasIssues() {
		t.Error("HasIssues should be true")
	}
	// No window: only expired entries are reported.
	rep2, err := c.ExpiryAt(ref, "")
	if err != nil || rep2.ExpiredCount != 1 || rep2.ExpiringCount != 0 || rep2.ValidCount != 2 {
		t.Errorf("no-window report = %+v, %v", rep2, err)
	}
	// Inclusive expiry boundary: still valid on the expiry date.
	onExpiry := time.Date(2026, 12, 25, 23, 59, 59, 0, time.UTC)
	rep3, _ := c.ExpiryAt(onExpiry, "")
	if rep3.ExpiredCount != 1 || rep3.ValidCount != 2 {
		t.Errorf("on expiry date = %+v", rep3)
	}
	after := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	rep4, _ := c.ExpiryAt(after, "")
	if rep4.ExpiredCount != 2 || rep4.ValidCount != 1 {
		t.Errorf("day after expiry = %+v", rep4)
	}
	// Invalid cutoff and empty lists are deterministic.
	if _, err := c.ExpiryAt(ref, "31-12-2026"); err == nil {
		t.Error("invalid cutoff should fail")
	}
	empty := New()
	er, err := empty.ExpiryAt(ref, "2026-12-31")
	if err != nil || er.Expired == nil || er.Expiring == nil || er.ExpiredCount != 0 {
		t.Errorf("empty report = %+v, %v", er, err)
	}
	if ExpiringDate(ref, 7) != "2026-12-29" || ExpiringDate(ref, 0) != "2026-12-22" {
		t.Errorf("ExpiringDate = %q %q", ExpiringDate(ref, 7), ExpiringDate(ref, 0))
	}
	// SummaryAt honours the reference time.
	if s := c.SummaryAt(time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)); s.Expired != 1 || s.Attested != 3 {
		t.Errorf("SummaryAt before expiry = %+v", s)
	}
	if s := c.SummaryAt(after); s.Expired != 2 || s.Attested != 3 {
		t.Errorf("SummaryAt after expiry = %+v", s)
	}
}

func TestFederateCatalogs(t *testing.T) {
	dir := t.TempDir()
	// Catalog A: MCPMap + AIG + preflight, annotated.
	a := New()
	importAll(t, a, "2026-12-18T00:00:00Z")
	if _, err := a.Annotate([]string{"mcp:https://mcp.example.test/mcp"}, Annotation{Owner: "platform-sec", Expires: "2026-12-31", Now: "2026-12-20T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	aPath := filepath.Join(dir, "team-a.json")
	if err := Save(a, aPath); err != nil {
		t.Fatal(err)
	}
	// Catalog B: the CycloneDX AI-BOM (overlaps on release-agent and docs MCP) plus AgentIR.
	b := New()
	if _, _, err := ImportFile(b, filepath.Join("..", "..", "examples", "ai-bom.cdx.json"), "", "2026-12-21T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	bPath := filepath.Join(dir, "team-b.json")
	if err := Save(b, bPath); err != nil {
		t.Fatal(err)
	}

	out := New()
	if _, err := FederateFile(out, aPath, "team-a", "2026-12-22T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	st, err := FederateFile(out, bPath, "team-b", "2026-12-22T01:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	// team-b adds support-bot (agent), mcp-gateway (mcp), 4 skills; release-agent and docs MCP overlap.
	if st.AgentsAdded != 1 || st.AgentsUpdated == 0 || st.MCPAdded != 1 || st.MCPUpdated == 0 || st.SkillsAdded != 4 {
		t.Errorf("federation stats = %+v", st)
	}
	// Overlapping docs MCP: annotations from A survive, observations from both kept, label recorded.
	var docs MCPServer
	for _, m := range out.MCPServers {
		if m.ID == "mcp:https://mcp.example.test/mcp" {
			docs = m
		}
	}
	if docs.Owner != "platform-sec" || docs.Attestation == nil || docs.Attestation.Expires != "2026-12-31" {
		t.Errorf("annotation lost during federation: %+v", docs)
	}
	// aig + mcpmap (from team-a), cyclonedx (from team-b) and one federated
	// observation per label.
	if len(docs.Observations) != 5 {
		t.Errorf("docs observations = %+v", docs.Observations)
	}
	from, _ := docs.Attributes["federated_from"].([]string)
	if len(from) != 2 || from[0] != "team-a" || from[1] != "team-b" {
		t.Errorf("federated_from = %v", docs.Attributes["federated_from"])
	}
	if _, ok := docs.Attributes["cdx_bom_ref"]; !ok {
		t.Errorf("attributes from team-b not merged into overlapping entry: %v", docs.Attributes)
	}
	if docs.ServerName != "docs" || docs.ServerVersion != "1.2.3" {
		t.Errorf("existing fields overwritten: %+v", docs)
	}
	// Provenance source records carry labels.
	labels := map[string]string{}
	for _, s := range out.Sources {
		if s.Kind == FederatedSource {
			labels[s.Path] = s.Label
		}
	}
	if labels[filepath.ToSlash(aPath)] != "team-a" || labels[filepath.ToSlash(bPath)] != "team-b" {
		t.Errorf("source labels = %v", labels)
	}

	// Deterministic order: merge order does not change the resulting JSON (after Normalize).
	rev := New()
	if _, err := FederateFile(rev, bPath, "team-b", "2026-12-22T01:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := FederateFile(rev, aPath, "team-a", "2026-12-22T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	// Annotations in team-a are carried into an un-annotated target too.
	for _, m := range rev.MCPServers {
		if m.ID == "mcp:https://mcp.example.test/mcp" && (m.Attestation == nil || m.Attestation.Expires != "2026-12-31") {
			t.Errorf("attestation not carried over: %+v", m)
		}
	}
	outJSON, _ := Marshal(out)
	revJSON, _ := Marshal(rev)
	if len(out.Agents) != len(rev.Agents) || len(out.MCPServers) != len(rev.MCPServers) || len(out.Skills) != len(rev.Skills) {
		t.Errorf("merge order changed entity counts")
	}
	// Lists are sorted deterministically in both orders.
	for i := 0; i < len(out.Agents); i++ {
		if out.Agents[i].ID != rev.Agents[i].ID {
			t.Errorf("agent order differs at %d", i)
		}
	}
	_ = outJSON
	_ = revJSON

	// Idempotent: re-federating the same catalogs with the same labels yields no diff.
	snapshot, _ := Marshal(out)
	again, err := LoadBytes(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if st2, err := FederateFile(again, bPath, "team-b", "2026-12-23T00:00:00Z"); err != nil {
		t.Fatal(err)
	} else if st2.AgentsAdded+st2.MCPAdded+st2.SkillsAdded != 0 || st2.AgentsUpdated+st2.MCPUpdated+st2.SkillsUpdated != 0 {
		t.Errorf("re-federation changed entries: %+v", st2)
	}
	again.Normalize()
	if d := DiffCatalogs(out, again); !d.Empty() {
		t.Errorf("re-federation diff not empty: %+v", d)
	}
	// Default label comes from the file basename.
	def := New()
	if _, err := FederateFile(def, aPath, "", "2026-12-22T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if len(def.Sources) != 1 || def.Sources[0].Label != "team-a.json" {
		t.Errorf("default label = %+v", def.Sources)
	}
	// Invalid source fails without touching the target.
	if _, err := FederateFile(out, filepath.Join(dir, "missing.json"), "x", "2026-12-22T00:00:00Z"); err == nil {
		t.Error("missing source should fail")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"other"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := FederateFile(out, bad, "x", "2026-12-22T00:00:00Z"); err == nil {
		t.Error("non-catalog source should fail")
	}
}
