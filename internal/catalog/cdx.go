package catalog

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// CycloneDX AI-BOM importer (CycloneDX 1.5 / 1.6 JSON, bomFormat "CycloneDX").
//
// Mapping (deterministic, documented in README):
//
//   - metadata.component is the BOM subject; it is not turned into an entry, but
//     its name/version are recorded as cdx_root_component on every entry.
//   - Every component in components[] (recursively, including nested
//     components[]) becomes exactly one catalog entry:
//     * mcp_server when the component carries an MCP marker: property
//       cdx:ai:mcp / agentsec:mcp truthy, property cdx:ai:protocol /
//       agentsec:protocol / protocol equal to "mcp", or an
//       application/service/platform component whose name, bom-ref or
//       description contains "mcp".
//     * agent when the component carries an agent marker: property
//       cdx:ai:agent / agentsec:agent / cdx:ai:is-agent truthy, or an
//       application/service/platform component whose name or bom-ref contains
//       "agent". Every other application/service/platform component is also an
//       agent entry (kind = component type).
//     * skill for every other component type (library, framework,
//       machine-learning-model, data, file, ...). Skill kind: "model" for
//       machine-learning-model, "dataset" for data, "library" for library,
//       "framework" for framework, "skill" otherwise.
//   - Owner: agentsec:owner / owner property, else supplier, publisher, first
//     author, group (first non-empty). Provider is publisher, else supplier.
//   - URL: cdx:ai:endpoint / cdx:ai:url / agentsec:endpoint / agentsec:url /
//     url / endpoint property, else the first externalReferences[].url.
//   - Provenance: bom-ref, component type, version, group, supplier,
//     publisher, author, license, purl, hashes (plus cdx_sha256), properties
//     (all cdx:ai:* and agentsec:* properties verbatim), external references,
//     description, parent bom-ref, BOM serial number and spec version are
//     stored in attributes; an observation with source "cyclonedx" is added.
//   - Attestation: a valid YYYY-MM-DD date in property agentsec:expires (or
//     cdx:ai:expires) becomes the entry's attestation expiry.
//
// IDs use the regular identity rules: mcp:<normalized-url> or mcp:<name>,
// agent:<normalized-url> or agent:<kind>/<name>, skill:<owner>/<name>.
// Re-importing the same BOM is idempotent and yields an empty diff.

// cdxSource is the source/observation name for CycloneDX AI-BOM entries.
const cdxSource = "cyclonedx"

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type cdxLicenseChoice struct {
	License struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type cdxExternalRef struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type cdxComponent struct {
	Type               string             `json:"type"`
	BOMRef             string             `json:"bom-ref"`
	Name               string             `json:"name"`
	Group              string             `json:"group"`
	Version            string             `json:"version"`
	Description        string             `json:"description"`
	Supplier           any                `json:"supplier"`
	Publisher          string             `json:"publisher"`
	Author             string             `json:"author"`
	Authors            []any              `json:"authors"`
	Purl               string             `json:"purl"`
	Licenses           []cdxLicenseChoice `json:"licenses"`
	Hashes             []cdxHash          `json:"hashes"`
	Properties         []cdxProperty      `json:"properties"`
	ExternalReferences []cdxExternalRef   `json:"externalReferences"`
	Components         []cdxComponent     `json:"components"`
}

type cdxMetadata struct {
	Component *cdxComponent `json:"component"`
}

type cdxBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber"`
	Version      int            `json:"version"`
	Metadata     *cdxMetadata   `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

// cdxPropertyMap flattens a component's properties. The first map keeps the
// original names; the second is keyed by lowercase name for case-insensitive
// lookups (later duplicates win, deterministically following input order).
func cdxPropertyMap(props []cdxProperty) (map[string]string, map[string]string) {
	if len(props) == 0 {
		return nil, nil
	}
	exact := make(map[string]string, len(props))
	lower := make(map[string]string, len(props))
	for _, p := range props {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			continue
		}
		val := strings.TrimSpace(p.Value)
		exact[name] = val
		lower[strings.ToLower(name)] = val
	}
	return exact, lower
}

// cdxLookup returns the first non-empty value among keys (case-insensitive).
func cdxLookup(lower map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(lower[strings.ToLower(k)]); v != "" {
			return v
		}
	}
	return ""
}

// cdxFlag reports whether a property value is present and not explicitly
// false-ish ("", false, no, 0, off).
func cdxFlag(lower map[string]string, keys ...string) bool {
	v := strings.ToLower(cdxLookup(lower, keys...))
	switch v {
	case "", "false", "no", "0", "n", "off", "none":
		return false
	}
	return true
}

// cdxOrgName extracts a display name from a CycloneDX organizational entity
// (either a string or an object with a name field).
func cdxOrgName(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if s, ok := x["name"].(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func cdxFirstAuthor(c cdxComponent) string {
	if s := strings.TrimSpace(c.Author); s != "" {
		return s
	}
	for _, a := range c.Authors {
		if s := cdxOrgName(a); s != "" {
			return s
		}
	}
	return ""
}

func cdxFirstLicense(c cdxComponent) string {
	for _, l := range c.Licenses {
		if s := strings.TrimSpace(l.Expression); s != "" {
			return s
		}
		if s := strings.TrimSpace(l.License.ID); s != "" {
			return s
		}
		if s := strings.TrimSpace(l.License.Name); s != "" {
			return s
		}
	}
	return ""
}

func cdxContains(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), sub)
}

// cdxSkillKind maps a CycloneDX component type to a catalog skill kind.
func cdxSkillKind(typ string) string {
	switch typ {
	case "machine-learning-model":
		return "model"
	case "data", "dataset":
		return "dataset"
	case "library":
		return "library"
	case "framework":
		return "framework"
	default:
		return "skill"
	}
}

// classifyCDX decides which catalog entity a component maps to. It returns
// "mcp_server", "agent" or "skill".
func classifyCDX(c cdxComponent, lower map[string]string) string {
	typ := strings.ToLower(strings.TrimSpace(c.Type))
	isApp := typ == "application" || typ == "service" || typ == "platform"
	if cdxFlag(lower, "cdx:ai:mcp", "agentsec:mcp") {
		return "mcp_server"
	}
	if strings.EqualFold(cdxLookup(lower, "cdx:ai:protocol", "agentsec:protocol", "protocol"), "mcp") {
		return "mcp_server"
	}
	if isApp && (cdxContains(c.Name, "mcp") || cdxContains(c.BOMRef, "mcp") || cdxContains(c.Description, "mcp")) {
		return "mcp_server"
	}
	if cdxFlag(lower, "cdx:ai:agent", "agentsec:agent", "cdx:ai:is-agent") {
		return "agent"
	}
	if isApp {
		return "agent"
	}
	return "skill"
}

// cdxComponentURL returns the component's endpoint URL, if any.
func cdxComponentURL(c cdxComponent, lower map[string]string) string {
	if u := cdxLookup(lower, "cdx:ai:endpoint", "cdx:ai:url", "agentsec:endpoint", "agentsec:url", "url", "endpoint"); u != "" {
		return u
	}
	for _, ref := range c.ExternalReferences {
		if u := strings.TrimSpace(ref.URL); u != "" {
			return u
		}
	}
	return ""
}

func cdxTransport(c cdxComponent, lower map[string]string, url string) string {
	t := strings.ToLower(cdxLookup(lower, "cdx:ai:transport", "agentsec:transport", "transport"))
	switch t {
	case "stdio", "http", "sse", "streamable":
		return t
	case "streamable-http", "streamable_http", "streamablehttp":
		return "streamable"
	case "":
		if url != "" {
			if tr := transportFromPath(url); tr != "" {
				return tr
			}
			return "unknown"
		}
		return ""
	default:
		if url != "" {
			if tr := transportFromPath(url); tr != "" {
				return tr
			}
		}
		return "unknown"
	}
}

// cdxAttributes builds the provenance attribute map for one component.
func cdxAttributes(bom cdxBOM, root *cdxComponent, c cdxComponent, exact map[string]string, parentRef string) map[string]any {
	attrs := map[string]any{}
	put := func(k, v string) {
		if s := strings.TrimSpace(v); s != "" {
			attrs[k] = s
		}
	}
	typ := strings.ToLower(strings.TrimSpace(c.Type))
	if typ == "" {
		typ = "other"
	}
	put("cdx_type", typ)
	put("cdx_bom_ref", c.BOMRef)
	put("cdx_version", c.Version)
	put("cdx_group", c.Group)
	put("cdx_purl", c.Purl)
	put("cdx_supplier", cdxOrgName(c.Supplier))
	put("cdx_publisher", c.Publisher)
	put("cdx_author", cdxFirstAuthor(c))
	put("cdx_license", cdxFirstLicense(c))
	put("cdx_parent_ref", parentRef)
	put("cdx_spec_version", bom.SpecVersion)
	put("cdx_serial_number", bom.SerialNumber)
	if root != nil {
		name := strings.TrimSpace(root.Name)
		ver := strings.TrimSpace(root.Version)
		switch {
		case name != "" && ver != "":
			attrs["cdx_root_component"] = name + "@" + ver
		case name != "":
			attrs["cdx_root_component"] = name
		case strings.TrimSpace(root.BOMRef) != "":
			attrs["cdx_root_component"] = root.BOMRef
		}
	}
	if len(c.Hashes) > 0 {
		hs := make([]string, 0, len(c.Hashes))
		for _, h := range c.Hashes {
			alg, content := strings.TrimSpace(h.Alg), strings.TrimSpace(h.Content)
			if alg == "" || content == "" {
				continue
			}
			hs = append(hs, strings.ToUpper(alg)+":"+strings.ToLower(content))
			if strings.EqualFold(alg, "SHA-256") {
				if _, ok := attrs["cdx_sha256"]; !ok {
					attrs["cdx_sha256"] = strings.ToLower(content)
				}
			}
		}
		sort.Strings(hs)
		if len(hs) > 0 {
			attrs["cdx_hashes"] = hs
		}
	}
	if len(exact) > 0 {
		attrs["cdx_properties"] = exact
	}
	if len(c.ExternalReferences) > 0 {
		refs := make([]string, 0, len(c.ExternalReferences))
		for _, r := range c.ExternalReferences {
			u := strings.TrimSpace(r.URL)
			if u == "" {
				continue
			}
			t := strings.TrimSpace(r.Type)
			if t != "" {
				refs = append(refs, t+":"+u)
			} else {
				refs = append(refs, u)
			}
		}
		sort.Strings(refs)
		if len(refs) > 0 {
			attrs["cdx_external_references"] = refs
		}
	}
	if d := strings.TrimSpace(c.Description); d != "" {
		attrs["description"] = d
	}
	return attrs
}

// cdxAttestation derives an attestation expiry from agentsec:expires /
// cdx:ai:expires when it is a valid YYYY-MM-DD date.
func cdxAttestation(owner string, lower map[string]string) *Attestation {
	exp := cdxLookup(lower, "agentsec:expires", "cdx:ai:expires")
	if exp == "" || ValidateDate(exp) != nil {
		return nil
	}
	return &Attestation{Owner: owner, Expires: exp, Note: "imported from CycloneDX AI-BOM property"}
}

// cdxImporter carries state shared across the recursive component walk.
type cdxImporter struct {
	c    *Catalog
	bom  cdxBOM
	root *cdxComponent
	ref  string
	now  string
	st   *MergeStats
}

// validateCDXComponents checks every component (recursively) before anything
// is merged, so a malformed component cannot leave a partially imported BOM.
func validateCDXComponents(components []cdxComponent, parentRef string) error {
	for i, comp := range components {
		if strings.TrimSpace(comp.Name) == "" && strings.TrimSpace(comp.BOMRef) == "" {
			return fmt.Errorf("CycloneDX component %d (parent %q) has neither name nor bom-ref", i, parentRef)
		}
		if len(comp.Components) > 0 {
			ref := strings.TrimSpace(comp.BOMRef)
			if ref == "" {
				ref = strings.TrimSpace(comp.Name)
			}
			if err := validateCDXComponents(comp.Components, ref); err != nil {
				return err
			}
		}
	}
	return nil
}

func (im *cdxImporter) walk(components []cdxComponent, parentRef string) error {
	for _, comp := range components {
		name := strings.TrimSpace(comp.Name)
		if name == "" {
			name = strings.TrimSpace(comp.BOMRef)
		}
		exact, lower := cdxPropertyMap(comp.Properties)
		typ := strings.ToLower(strings.TrimSpace(comp.Type))
		if typ == "" {
			typ = "other"
		}
		owner := cdxLookup(lower, "agentsec:owner", "cdx:ai:owner", "owner")
		if owner == "" {
			owner = firstNonEmpty(cdxOrgName(comp.Supplier), comp.Publisher, cdxFirstAuthor(comp), comp.Group)
		}
		provider := firstNonEmpty(comp.Publisher, cdxOrgName(comp.Supplier))
		url := cdxComponentURL(comp, lower)
		attrs := cdxAttributes(im.bom, im.root, comp, exact, parentRef)
		obs := Observation{Source: cdxSource, Ref: im.ref, URL: url, ObservedAt: im.now, LastSeen: im.now}
		att := cdxAttestation(owner, lower)
		first, last := mergeTime(im.now, im.now)
		switch classifyCDX(comp, lower) {
		case "mcp_server":
			m := MCPServer{
				ID: MCPServerID(url, name, ""), Name: name, Transport: cdxTransport(comp, lower, url), URL: url,
				Auth:  cdxLookup(lower, "cdx:ai:auth", "agentsec:auth", "auth"),
				Owner: owner, Provider: provider, ServerName: comp.Name, ServerVersion: comp.Version,
				ProtocolVersion: cdxLookup(lower, "cdx:ai:protocol-version", "agentsec:protocol-version"),
				Source:          cdxSource, Attributes: attrs, Attestation: att, FirstSeen: first, LastSeen: last,
				Observations: []Observation{obs},
			}
			added, mst := im.c.MergeMCPServer(m)
			if added {
				im.st.MCPAdded++
			} else if mst != nil {
				im.st.MCPUpdated += mst.MCPUpdated
				im.st.ToolsAdded += mst.ToolsAdded
				im.st.FindingsAdded += mst.FindingsAdded
			}
		case "agent":
			a := Agent{
				ID: AgentID(typ, name, url), Name: name, Kind: typ, Provider: provider, Owner: owner,
				URL: url, Source: cdxSource, Attributes: attrs, Attestation: att, FirstSeen: first, LastSeen: last,
				Observations: []Observation{obs},
			}
			added, ast := im.c.MergeAgent(a)
			if added {
				im.st.AgentsAdded++
			} else if ast != nil {
				im.st.AgentsUpdated += ast.AgentsUpdated
				im.st.FindingsAdded += ast.FindingsAdded
			}
		default:
			kind := cdxSkillKind(typ)
			sk := Skill{
				ID: SkillID(kind, owner, name), Name: name, Description: comp.Description, Kind: kind,
				Owner: owner, Provider: provider, Source: cdxSource, Attributes: attrs, Attestation: att,
				Observations: []Observation{obs},
			}
			added, sst := im.c.MergeSkill(sk)
			if added {
				im.st.SkillsAdded++
			} else if sst != nil {
				im.st.SkillsUpdated += sst.SkillsUpdated
			}
		}
		if len(comp.Components) > 0 {
			ref := strings.TrimSpace(comp.BOMRef)
			if ref == "" {
				ref = name
			}
			if err := im.walk(comp.Components, ref); err != nil {
				return err
			}
		}
	}
	return nil
}

// importCycloneDX imports a CycloneDX 1.5/1.6 JSON BOM (AI-BOM or SBOM).
func importCycloneDX(c *Catalog, data []byte, path, now string) (MergeStats, error) {
	var st MergeStats
	var bom cdxBOM
	if err := json.Unmarshal(data, &bom); err != nil {
		return st, fmt.Errorf("parse CycloneDX BOM: %w", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		return st, fmt.Errorf("unsupported bomFormat %q (want CycloneDX)", bom.BOMFormat)
	}
	switch bom.SpecVersion {
	case "1.5", "1.6":
	default:
		return st, fmt.Errorf("unsupported CycloneDX specVersion %q (want 1.5 or 1.6)", bom.SpecVersion)
	}
	if bom.Metadata == nil || bom.Metadata.Component == nil {
		return st, fmt.Errorf("CycloneDX BOM is missing metadata.component")
	}
	if err := validateCDXComponents(bom.Components, ""); err != nil {
		return MergeStats{}, err
	}
	ref := firstNonEmpty(strings.TrimSpace(bom.SerialNumber), filepath.Base(path))
	im := &cdxImporter{c: c, bom: bom, root: bom.Metadata.Component, ref: ref, now: now, st: &st}
	if err := im.walk(bom.Components, ""); err != nil {
		return MergeStats{}, err
	}
	return st, nil
}
