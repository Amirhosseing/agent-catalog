package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Federation: merge another agent-catalog/v1 catalog into a target catalog.
//
// Rules (deterministic and idempotent):
//   - Entries are merged by their existing catalog ID (the identity rules
//     already encoded in the source catalog: URL-based for external agents/MCP
//     servers, name/harness for local ones, owner+name for skills). Overlapping
//     entries merge additively with the regular merge rules: empty fields are
//     filled, lists/tools/findings are unioned and sorted, exposure is
//     monotonic, and existing attributes win.
//   - Every federated entry gains an observation {source: "federated", ref:
//     <label>} (original observations are kept) and the label is appended to
//     the entry's attributes.federated_from list.
//   - Attestations are carried over: an entry without an attestation adopts the
//     source attestation; an existing attestation is kept (it is the target's
//     manual review record).
//   - The source catalog is recorded in sources[] as {kind: "federated", path,
//     label, imported_at, sha256}.
//   - label defaults to the source catalog's own federated label (if the source
//     was itself federated from a single labeled catalog) or the source file
//     basename.
//
// Re-federating the same catalog with the same label produces an empty diff and
// no duplicate observations.

// FederatedSource is the provenance source name used for federated entries.
const FederatedSource = "federated"

// Federate merges src into dst. label may be empty (derived from src/path).
// sourcePath is recorded in sources[] (slash-normalized), sha256Hex is the
// digest of the source file bytes, and now is the RFC3339 timestamp recorded
// for the federation provenance.
func Federate(dst, src *Catalog, label, sourcePath, sha256Hex, now string) MergeStats {
	var total MergeStats
	src.Normalize()
	label = strings.TrimSpace(label)
	if label == "" {
		label = defaultFederationLabel(src, sourcePath)
	}
	fedObs := func(url string) Observation {
		// No timestamp: the federation observation identifies "seen in label",
		// so re-federating later never duplicates it.
		return Observation{Source: FederatedSource, Ref: label, URL: url}
	}
	addFederated := func(attrs map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range attrs {
			out[k] = v
		}
		out["federated_from"] = appendLabel(out["federated_from"], label)
		return out
	}
	for _, a := range src.Agents {
		cp := a
		cp.Observations = append(append([]Observation{}, a.Observations...), fedObs(a.URL))
		cp.Attributes = addFederated(a.Attributes)
		added, st := dst.MergeAgent(cp)
		if added {
			total.AgentsAdded++
		} else if st != nil {
			total.AgentsUpdated += st.AgentsUpdated
			total.FindingsAdded += st.FindingsAdded
		}
	}
	for _, m := range src.MCPServers {
		cp := m
		cp.Observations = append(append([]Observation{}, m.Observations...), fedObs(m.URL))
		cp.Attributes = addFederated(m.Attributes)
		added, st := dst.MergeMCPServer(cp)
		if added {
			total.MCPAdded++
		} else if st != nil {
			total.MCPUpdated += st.MCPUpdated
			total.ToolsAdded += st.ToolsAdded
			total.FindingsAdded += st.FindingsAdded
		}
	}
	for _, s := range src.Skills {
		cp := s
		cp.Observations = append(append([]Observation{}, s.Observations...), fedObs(""))
		cp.Attributes = addFederated(s.Attributes)
		added, st := dst.MergeSkill(cp)
		if added {
			total.SkillsAdded++
		} else if st != nil {
			total.SkillsUpdated += st.SkillsUpdated
		}
	}
	rec := SourceRecord{Kind: FederatedSource, Path: filepath.ToSlash(sourcePath), Label: label, ImportedAt: now, SHA256: strings.ToLower(strings.TrimSpace(sha256Hex))}
	if dst.AddSource(rec) {
		total.SourcesRecorded++
	}
	if now != "" {
		dst.UpdatedAt = now
		dst.GeneratedAt = firstNonEmpty(dst.GeneratedAt, now)
	}
	dst.Normalize()
	return total
}

func defaultFederationLabel(src *Catalog, sourcePath string) string {
	if len(src.Sources) == 1 && src.Sources[0].Kind == FederatedSource && strings.TrimSpace(src.Sources[0].Label) != "" {
		return strings.TrimSpace(src.Sources[0].Label)
	}
	base := filepath.Base(strings.TrimSpace(sourcePath))
	if base == "" || base == "." || base == string(filepath.Separator) {
		return "catalog"
	}
	return base
}

// appendLabel adds label to a federated_from attribute value (string or list).
func appendLabel(existing any, label string) []string {
	var out []string
	switch x := existing.(type) {
	case []string:
		out = append(out, x...)
	case []any:
		for _, v := range x {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		if strings.TrimSpace(x) != "" {
			out = append(out, x)
		}
	}
	if label = strings.TrimSpace(label); label == "" {
		return uniqueSorted(out)
	}
	for _, s := range out {
		if s == label {
			return uniqueSorted(out)
		}
	}
	out = append(out, label)
	return uniqueSorted(out)
}

// FederateFile loads another agent-catalog/v1 catalog from path and merges it
// into dst. The source file must be a valid catalog (strict loader).
func FederateFile(dst *Catalog, path, label, now string) (MergeStats, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return MergeStats{}, err
	}
	src, err := LoadBytes(data)
	if err != nil {
		return MergeStats{}, fmt.Errorf("%s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	return Federate(dst, src, label, path, hex.EncodeToString(sum[:]), now), nil
}
