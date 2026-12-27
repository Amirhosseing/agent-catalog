// Command agent-catalog is a persistent, offline registry of agents, MCP
// servers and skills fed by MCPMap inventories, Agent Identity Graph
// snapshots and agent-preflight reports.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Amirhosseing/agent-catalog/internal/catalog"
	"github.com/Amirhosseing/agent-catalog/internal/notify"
	"github.com/Amirhosseing/agent-catalog/internal/selftest"
	"github.com/Amirhosseing/agent-catalog/internal/server"
	"github.com/Amirhosseing/agent-catalog/internal/sign"
	"github.com/Amirhosseing/agent-catalog/internal/version"
)

const usageText = `agent-catalog — offline registry of agents, MCP servers and skills

Usage:
  agent-catalog import --catalog FILE [--kind auto|mcpmap|aig|agent-preflight|agentir|cyclonedx|catalog]
                       [--verify-key FILE ...] [--threshold N] [--require-signature]
                       [--label NAME] [--now RFC3339] <file...>
  agent-catalog list   --catalog FILE [--kind agent|mcp|skill] [--text Q] [--source S] [--owner O]
                       [--environment E] [--state STATE] [--tag T] [--severity SEV] [--exposed]
                       [--expired] [--expiring-before YYYY-MM-DD] [--now RFC3339]
                       [--out text|json|markdown] [--output FILE] [--limit N]
  agent-catalog show   --catalog FILE <id>        Show one catalog entry in full
  agent-catalog stats  --catalog FILE [--json]    Summary counts
  agent-catalog export --catalog FILE [--out json|text|markdown|csv] [--output FILE]
                       [--sign-key FILE] [--signed-at RFC3339]
  agent-catalog diff   <old-catalog.json> <new-catalog.json> [--out text|json|markdown]
  agent-catalog annotate --catalog FILE <id...> [--owner NAME] [--expires YYYY-MM-DD]
                       [--note TEXT] [--clear] [--clear-expiry] [--now RFC3339]
  agent-catalog check  --catalog FILE [--expiring-within DAYS] [--fail-on-expired]
                       [--now RFC3339] [--out text|json]
  agent-catalog notify --catalog FILE --webhook-url URL [--expiring-before DAYS]
                       [--token-file FILE] [--dry-run] [--fail-on-expired] [--stats]
                       [--now RFC3339] [--timeout DURATION] [--attempts N]
  agent-catalog merge  --catalog FILE [--source OTHER.json ...] [--label NAME] [--now RFC3339]
  agent-catalog federate --catalog FILE --source OTHER.json [--source OTHER2.json ...]
                       [--label NAME] [--now RFC3339]
  agent-catalog serve  --catalog FILE [--listen 127.0.0.1:8090] [--token-file FILE]
  agent-catalog keygen [--private agent-catalog-private.pem] [--public agent-catalog-public.pem]
  agent-catalog sign   --key PRIVATE.pem [--key PRIVATE2.pem ...] [--output FILE] [--now RFC3339] <file>
  agent-catalog verify --public-key PUBLIC.pem [--public-key PUBLIC2.pem ...] [--threshold N]
                       [--sig FILE] [--json] <file>
  agent-catalog rotate --old-key OLD.pem --new-key NEW.pem [--now RFC3339] <file...>
  agent-catalog doctor                            Offline self-test with synthetic fixtures
  agent-catalog version [--json]
  agent-catalog help

Notes:
  * Imports are offline and read-only; they never execute anything from the
    input artifacts. Network access is never used, except the optional
    read-only HTTP server started explicitly by "serve" (loopback by default)
    and webhook delivery started explicitly by "notify --webhook-url".
  * MCPMap inventories (mcpmap.inventory/v1), AIG snapshots
    (agent-identity-graph/v1), agent-preflight JSON reports, AgentIR case
    manifests (agentir.case/v1), CycloneDX 1.5/1.6 AI-BOMs (bomFormat
    "CycloneDX") and other agent-catalog/v1 catalogs are auto-detected.
  * Entries merge deterministically by identity: external MCP servers and A2A
    agents by URL, local MCP servers by name/command, skills by owner+name.
  * Catalog JSON schema: agent-catalog/v1. Default catalog file: catalog.json.
  * Signatures are detached Ed25519 sidecars: single <file>.sig
    (agent-catalog.signature/v1) or multi-signature bundles <file>.sig.json
    (agent-catalog.signatures/v1). "verify" accepts repeated --public-key with
    an M-of-N --threshold and also verifies mcpmap, agentir and
    agent-identity-graph source artifact signatures with pinned public keys.
  * "check" exits 2 when expired attestations are found and --fail-on-expired
    is set; "notify" exits 2 the same way after delivering (or printing) the
    payload.
`

const defaultCatalogFile = "catalog.json"

// notifyContext is a test seam for the signal-aware serve context.
var notifyContext = signal.NotifyContext

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usageText)
		return 0
	}
	switch cmd := strings.ToLower(args[0]); cmd {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	case "version", "--version":
		if len(args) > 1 && args[1] == "--json" {
			b, _ := json.MarshalIndent(map[string]string{"name": "agent-catalog", "version": version.Version, "commit": version.Commit, "date": version.Date}, "", "  ")
			fmt.Fprintln(stdout, string(b))
			return 0
		}
		fmt.Fprintf(stdout, "agent-catalog %s (commit %s, built %s)\n", version.Version, version.Commit, version.Date)
		return 0
	case "import":
		return cmdImport(args[1:], stdout, stderr)
	case "list":
		return cmdList(args[1:], stdout, stderr)
	case "show":
		return cmdShow(args[1:], stdout, stderr)
	case "stats":
		return cmdStats(args[1:], stdout, stderr)
	case "export":
		return cmdExport(args[1:], stdout, stderr)
	case "diff":
		return cmdDiff(args[1:], stdout, stderr)
	case "annotate":
		return cmdAnnotate(args[1:], stdout, stderr)
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "keygen":
		return cmdKeygen(args[1:], stdout, stderr)
	case "sign":
		return cmdSign(args[1:], stdout, stderr)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	case "rotate":
		return cmdRotate(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "notify":
		return cmdNotify(args[1:], stdout, stderr)
	case "merge", "federate":
		return cmdMerge(args[1:], stdout, stderr)
	case "doctor":
		res, err := selftest.Run(version.Version)
		if err != nil {
			fmt.Fprintf(stderr, "error: doctor failed: %v\n", err)
			return 1
		}
		fmt.Fprint(stdout, res.Output)
		if !res.OK {
			return 1
		}
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n%s", args[0], usageText)
		return 1
	}
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet("agent-catalog "+name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parse(fs *flag.FlagSet, args []string, stderr io.Writer) (int, bool) {
	// Allow flags after positional arguments (e.g. `diff old.json new.json --out json`).
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if len(a) > 1 && strings.HasPrefix(a, "-") {
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				flagArgs = append(flagArgs, a)
				continue
			}
			f := fs.Lookup(name)
			if f == nil {
				flagArgs = append(flagArgs, a)
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				flagArgs = append(flagArgs, a)
				continue
			}
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				flagArgs = append(flagArgs, args[i+1])
				i++
			}
		} else {
			posArgs = append(posArgs, a)
		}
	}
	if err := fs.Parse(append(flagArgs, posArgs...)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0, true
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1, true
	}
	return 0, false
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintf(stderr, "error: %v\n", err)
	return 1
}

func writeOutput(path, content string, stdout io.Writer) error {
	if path == "" || path == "-" {
		_, err := io.WriteString(stdout, content)
		return err
	}
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func loadCatalog(path string, mustExist bool) (*catalog.Catalog, error) {
	if mustExist {
		return catalog.Load(path)
	}
	return catalog.LoadOrNew(path)
}

// repeatable collects a repeatable string flag in order.
type repeatable []string

func (r *repeatable) String() string { return strings.Join(*r, ",") }
func (r *repeatable) Set(v string) error {
	*r = append(*r, v)
	return nil
}

// nonEmpty returns the trimmed non-empty values of a repeatable flag.
func (r repeatable) nonEmpty() []string {
	var out []string
	for _, v := range r {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("import")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file (created if missing)")
	kind := fs.String("kind", "auto", "artifact kind: auto | mcpmap | aig | agent-preflight | agentir | cyclonedx | catalog")
	now := fs.String("now", "", "fixed RFC3339 timestamp for provenance fields")
	var verifyKeys repeatable
	fs.Var(&verifyKeys, "verify-key", "verify each artifact's signature with this Ed25519 public key PEM (repeatable; <file>.sig.json bundle or <file>.sig sidecar)")
	threshold := fs.Int("threshold", 0, "with --verify-key: required number of valid signatures (default: all supplied keys)")
	requireSig := fs.Bool("require-signature", false, "fail when an imported artifact has no detached signature (requires --verify-key)")
	label := fs.String("label", "", "federation label for imported agent-catalog/v1 catalog files (default: file basename)")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	files := fs.Args()
	if len(files) == 0 {
		return fail(stderr, fmt.Errorf("import requires at least one artifact file"))
	}
	keys := verifyKeys.nonEmpty()
	if *requireSig && len(keys) == 0 {
		return fail(stderr, fmt.Errorf("--require-signature requires --verify-key FILE"))
	}
	if len(keys) == 0 && *threshold != 0 {
		return fail(stderr, fmt.Errorf("--threshold requires at least one --verify-key FILE"))
	}
	if len(keys) > 0 {
		if *threshold < 0 {
			return fail(stderr, fmt.Errorf("invalid --threshold %d: must be >= 1", *threshold))
		}
		if *threshold > len(keys) {
			return fail(stderr, fmt.Errorf("invalid --threshold %d: exceeds the number of --verify-key values (%d)", *threshold, len(keys)))
		}
	}
	ts := strings.TrimSpace(*now)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	} else if _, err := time.Parse(time.RFC3339, ts); err != nil {
		return fail(stderr, fmt.Errorf("invalid --now %q: %w", *now, err))
	}
	c, err := loadCatalog(*catalogPath, false)
	if err != nil {
		return fail(stderr, err)
	}
	// Verify all artifacts before importing any so a bad signature leaves the
	// catalog untouched.
	if len(keys) > 0 {
		for _, f := range files {
			res, verified, err := sign.VerifySourceFileThreshold(f, keys, *threshold, *requireSig)
			if err != nil {
				return fail(stderr, fmt.Errorf("%s: %w", f, err))
			}
			if verified {
				fmt.Fprintf(stdout, "verified %s: schema=%s key_id=%s threshold=%d/%d sha256=%s\n", f, res.Schema, res.KeyID, res.Required, res.KeysSupplied, res.SHA256)
			} else {
				fmt.Fprintf(stderr, "warning: %s has no detached signature (%s or %s); importing unverified\n", f, sign.SignaturePath(f), sign.BundlePath(f))
			}
		}
	}
	var total catalog.MergeStats
	for _, f := range files {
		// Catalog files (agent-catalog/v1) are federated instead of parsed as a
		// source artifact, so labels and federated_from provenance are applied.
		if isCatalogFile(f, *kind) {
			st, err := catalog.FederateFile(c, f, *label, ts)
			if err != nil {
				return fail(stderr, fmt.Errorf("%s: %w", f, err))
			}
			total.AgentsAdded += st.AgentsAdded
			total.AgentsUpdated += st.AgentsUpdated
			total.MCPAdded += st.MCPAdded
			total.MCPUpdated += st.MCPUpdated
			total.SkillsAdded += st.SkillsAdded
			total.SkillsUpdated += st.SkillsUpdated
			total.FindingsAdded += st.FindingsAdded
			total.ToolsAdded += st.ToolsAdded
			total.SourcesRecorded += st.SourcesRecorded
			fmt.Fprintf(stdout, "%s: kind=catalog (federated) agents +%d/~%d mcp +%d/~%d skills +%d/~%d tools +%d findings +%d\n",
				f, st.AgentsAdded, st.AgentsUpdated, st.MCPAdded, st.MCPUpdated, st.SkillsAdded, st.SkillsUpdated, st.ToolsAdded, st.FindingsAdded)
			continue
		}
		k, st, err := catalog.ImportFile(c, f, *kind, ts)
		if err != nil {
			return fail(stderr, fmt.Errorf("%s: %w", f, err))
		}
		total.AgentsAdded += st.AgentsAdded
		total.AgentsUpdated += st.AgentsUpdated
		total.MCPAdded += st.MCPAdded
		total.MCPUpdated += st.MCPUpdated
		total.SkillsAdded += st.SkillsAdded
		total.SkillsUpdated += st.SkillsUpdated
		total.FindingsAdded += st.FindingsAdded
		total.ToolsAdded += st.ToolsAdded
		total.SourcesRecorded += st.SourcesRecorded
		fmt.Fprintf(stdout, "%s: kind=%s agents +%d/~%d mcp +%d/~%d skills +%d/~%d tools +%d findings +%d\n",
			f, k, st.AgentsAdded, st.AgentsUpdated, st.MCPAdded, st.MCPUpdated, st.SkillsAdded, st.SkillsUpdated, st.ToolsAdded, st.FindingsAdded)
	}
	if err := catalog.Save(c, *catalogPath); err != nil {
		return fail(stderr, err)
	}
	sum := c.Summary()
	fmt.Fprintf(stdout, "catalog %s: agents=%d (+%d) mcp_servers=%d (+%d) skills=%d (+%d) findings +%d tools +%d\n",
		*catalogPath, sum.Agents, total.AgentsAdded, sum.MCPServers, total.MCPAdded, sum.Skills, total.SkillsAdded, total.FindingsAdded, total.ToolsAdded)
	return 0
}

// isCatalogFile reports whether path should be federated rather than imported
// as a source artifact: either --kind forced "catalog", or the content is
// auto-detected as an agent-catalog/v1 document. Unreadable or non-JSON files
// return false so the regular importer reports the error.
func isCatalogFile(path, kind string) bool {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "catalog" {
		return true
	}
	if k != "" && k != "auto" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return catalog.DetectKind(data) == "catalog"
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("list")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file")
	kind := fs.String("kind", "", "filter: agent | mcp | skill")
	text := fs.String("text", "", "substring search over IDs, names, URLs and related names")
	source := fs.String("source", "", "filter by source: mcpmap | aig | agent-preflight")
	owner := fs.String("owner", "", "filter by owner/agent name")
	environment := fs.String("environment", "", "filter by environment/engagement label")
	state := fs.String("state", "", "filter MCP servers by state (candidate, reachable, not_found, ...)")
	tag := fs.String("tag", "", "filter by skill/tag/tool name")
	severity := fs.String("severity", "", "filter entries with a finding of this severity")
	exposed := fs.Bool("exposed", false, "only internet-exposed entries")
	expired := fs.Bool("expired", false, "only entries whose attestation expiry date has passed")
	expiringBefore := fs.String("expiring-before", "", "only entries whose attestation expires on or before YYYY-MM-DD")
	nowFlag := fs.String("now", "", "fixed RFC3339 reference time for --expired (default now)")
	outFmt := fs.String("out", "text", "output format: text | json | markdown")
	output := fs.String("output", "", "write results to file instead of stdout")
	limit := fs.Int("limit", 1000, "maximum results per kind")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, fmt.Errorf("list takes no positional arguments (got %q)", fs.Arg(0)))
	}
	if strings.TrimSpace(*expiringBefore) != "" {
		if err := catalog.ValidateDate(*expiringBefore); err != nil {
			return fail(stderr, fmt.Errorf("invalid --expiring-before: %w", err))
		}
	}
	var now time.Time
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*nowFlag))
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q (want RFC3339): %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	res := c.Search(catalog.Query{Kind: *kind, Text: *text, Source: *source, Tag: *tag, Owner: *owner, Environment: *environment, Exposed: *exposed, State: *state, Severity: *severity, Expired: *expired, ExpiresBefore: strings.TrimSpace(*expiringBefore), Now: now, Limit: *limit})
	var content string
	switch strings.ToLower(*outFmt) {
	case "text":
		content = catalog.RenderQueryText(res)
	case "json":
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return fail(stderr, err)
		}
		content = string(b) + "\n"
	case "md", "markdown":
		content = catalog.RenderQueryMarkdown(res)
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want text, json or markdown)", *outFmt))
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	return 0
}

func cmdShow(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("show")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() != 1 {
		return fail(stderr, fmt.Errorf("show requires exactly one catalog entry ID"))
	}
	id := fs.Arg(0)
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	for _, a := range c.Agents {
		if a.ID == id {
			return printJSON(stdout, a, stderr)
		}
	}
	for _, m := range c.MCPServers {
		if m.ID == id {
			return printJSON(stdout, m, stderr)
		}
	}
	for _, s := range c.Skills {
		if s.ID == id {
			return printJSON(stdout, s, stderr)
		}
	}
	return fail(stderr, fmt.Errorf("catalog entry %q not found", id))
}

func printJSON(stdout io.Writer, v any, stderr io.Writer) int {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, string(b))
	return 0
}

func cmdStats(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("stats")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file")
	asJSON := fs.Bool("json", false, "JSON output")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	c.Normalize()
	sum := c.Summary()
	if *asJSON {
		out := map[string]any{
			"schema": catalog.Schema, "sources": len(c.Sources), "summary": sum,
			"agents": len(c.Agents), "mcp_servers": len(c.MCPServers), "skills": len(c.Skills),
			"updated_at": c.UpdatedAt,
		}
		return printJSON(stdout, out, stderr)
	}
	fmt.Fprintf(stdout, "Catalog: %s\n", *catalogPath)
	fmt.Fprintf(stdout, "Sources: %d\n", len(c.Sources))
	fmt.Fprintf(stdout, "Agents: %d\n", sum.Agents)
	fmt.Fprintf(stdout, "MCP servers: %d\n", sum.MCPServers)
	fmt.Fprintf(stdout, "Skills: %d\n", sum.Skills)
	fmt.Fprintf(stdout, "Linked findings: %d\n", sum.Findings)
	fmt.Fprintf(stdout, "Internet-exposed entries: %d\n", sum.InternetExposed)
	fmt.Fprintf(stdout, "Attested entries: %d\n", sum.Attested)
	fmt.Fprintf(stdout, "Expired attestations: %d\n", sum.Expired)
	fmt.Fprintf(stdout, "Agents by source: %s\n", formatCounts(sum.AgentsBySource))
	fmt.Fprintf(stdout, "MCP servers by source: %s\n", formatCounts(sum.MCPBySource))
	fmt.Fprintf(stdout, "Skills by source: %s\n", formatCounts(sum.SkillsBySource))
	fmt.Fprintf(stdout, "Updated: %s\n", firstNonEmpty(c.UpdatedAt, "never"))
	return 0
}

func formatCounts(m map[string]int) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	// stable insertion sort (small maps)
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func cmdExport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("export")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file")
	outFmt := fs.String("out", "json", "output format: json | text | markdown | csv")
	output := fs.String("output", "", "write export to file instead of stdout")
	signKey := fs.String("sign-key", "", "optional Ed25519 private key PEM: write a detached signature for the export (<output>.sig)")
	signedAt := fs.String("signed-at", "", "fixed RFC3339 signing time for --sign-key (default now)")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, fmt.Errorf("export takes no positional arguments (got %q)", fs.Arg(0)))
	}
	if strings.TrimSpace(*signKey) != "" && (strings.TrimSpace(*output) == "" || *output == "-") {
		return fail(stderr, fmt.Errorf("--sign-key requires --output FILE (the export is signed as written)"))
	}
	signTime := time.Now().UTC()
	if strings.TrimSpace(*signedAt) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*signedAt))
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --signed-at %q (want RFC3339): %w", *signedAt, err))
		}
		signTime = t.UTC()
	}
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	c.Normalize()
	var content string
	switch strings.ToLower(*outFmt) {
	case "json":
		content, err = catalog.RenderJSON(c)
		if err != nil {
			return fail(stderr, err)
		}
	case "text":
		content = catalog.RenderQueryText(c.Search(catalog.Query{}))
	case "md", "markdown":
		content = catalog.RenderQueryMarkdown(c.Search(catalog.Query{}))
	case "csv":
		content = catalog.RenderCSV(c)
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want json, text, markdown or csv)", *outFmt))
	}
	var sig *sign.Signature
	if key := strings.TrimSpace(*signKey); key != "" {
		s, err := sign.SignBytes(filepath.Base(*output), []byte(content), key, signTime)
		if err != nil {
			return fail(stderr, err)
		}
		sig = &s
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if sig != nil {
		sigFile := *output + sign.SigSuffix
		if err := sign.WriteSignature(*sig, sigFile); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stderr, "agent-catalog: export signed (%s), signature written to %s\n", sig.KeyID, sigFile)
	}
	return 0
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff")
	outFmt := fs.String("out", "text", "output format: text | json | markdown")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() != 2 {
		return fail(stderr, fmt.Errorf("diff requires two catalog paths: <old> <new>"))
	}
	oldC, err := catalog.Load(fs.Arg(0))
	if err != nil {
		return fail(stderr, err)
	}
	newC, err := catalog.Load(fs.Arg(1))
	if err != nil {
		return fail(stderr, err)
	}
	d := catalog.DiffCatalogs(oldC, newC)
	switch strings.ToLower(*outFmt) {
	case "text":
		fmt.Fprint(stdout, catalog.RenderDiffText(d))
	case "json":
		b, _ := json.MarshalIndent(d, "", "  ")
		fmt.Fprintln(stdout, string(b))
		if !d.Empty() {
			return 2
		}
		return 0
	case "md", "markdown":
		fmt.Fprint(stdout, catalog.RenderDiffMarkdown(d))
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want text, json or markdown)", *outFmt))
	}
	if !d.Empty() {
		return 2
	}
	return 0
}

func cmdAnnotate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("annotate")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file")
	owner := fs.String("owner", "", "owner name to set on the entry")
	expires := fs.String("expires", "", "attestation expiry date YYYY-MM-DD (UTC, valid through end of day)")
	note := fs.String("note", "", "free-form attestation note")
	clear := fs.Bool("clear", false, "remove the attestation annotation from the entry")
	clearExpiry := fs.Bool("clear-expiry", false, "remove only the attestation expiry date")
	nowFlag := fs.String("now", "", "fixed RFC3339 timestamp for attestation updated_at (default now)")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	ids := fs.Args()
	if len(ids) == 0 {
		return fail(stderr, fmt.Errorf("annotate requires at least one catalog entry ID"))
	}
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	ann := catalog.Annotation{Owner: *owner, Expires: *expires, Note: *note, Clear: *clear, ClearExpiry: *clearExpiry, Now: *nowFlag}
	n, err := c.Annotate(ids, ann)
	if err != nil {
		return fail(stderr, err)
	}
	if err := catalog.Save(c, *catalogPath); err != nil {
		return fail(stderr, err)
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(*nowFlag)); err == nil {
			now = t.UTC()
		}
	}
	for _, id := range ids {
		entryOwner, att, ok := lookupEntryAnnotation(c, strings.TrimSpace(id))
		if !ok {
			continue
		}
		exp := "-"
		status := "none"
		if att != nil && att.Expires != "" {
			exp = att.Expires
			status = catalog.ExpiryStatus(att, now)
		}
		fmt.Fprintf(stdout, "annotated %s: owner=%s expires=%s status=%s\n", id, firstNonEmpty(entryOwner, "-"), exp, status)
	}
	fmt.Fprintf(stdout, "catalog %s: %d entr%s annotated\n", *catalogPath, n, pluralY(n))
	return 0
}

func pluralY(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

func lookupEntryAnnotation(c *catalog.Catalog, id string) (string, *catalog.Attestation, bool) {
	for _, a := range c.Agents {
		if a.ID == id {
			return a.Owner, a.Attestation, true
		}
	}
	for _, m := range c.MCPServers {
		if m.ID == id {
			return m.Owner, m.Attestation, true
		}
	}
	for _, s := range c.Skills {
		if s.ID == id {
			return firstNonEmpty(s.Owner, s.AgentName), s.Attestation, true
		}
	}
	return "", nil, false
}

func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("serve")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file")
	listen := fs.String("listen", "127.0.0.1:8090", "listen address (loopback default; non-loopback requires a bearer token)")
	tokenFile := fs.String("token-file", "", "file containing a bearer token (or set AGENT_CATALOG_TOKEN)")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, fmt.Errorf("serve takes no positional arguments (got %q)", fs.Arg(0)))
	}
	token, err := serveToken(*tokenFile)
	if err != nil {
		return fail(stderr, err)
	}
	if err := validateListen(*listen, token); err != nil {
		return fail(stderr, err)
	}
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	c.Normalize()
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fail(stderr, fmt.Errorf("listen %s: %w", *listen, err))
	}
	h := server.NewHandler(c, version.Version, token)
	srv := server.NewHTTPServer(ln.Addr().String(), h)
	authMode := "none (loopback)"
	if token != "" {
		authMode = "bearer token"
	}
	fmt.Fprintf(stdout, "agent-catalog: serving read-only catalog %s on http://%s (auth: %s)\n", *catalogPath, ln.Addr().String(), authMode)
	ctx, stop := notifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fail(stderr, err)
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		fmt.Fprintln(stderr, "agent-catalog: server stopped")
	}
	return 0
}

// serveToken reads the bearer token from --token-file (preferred) or the
// AGENT_CATALOG_TOKEN environment variable.
func serveToken(tokenFile string) (string, error) {
	var tok string
	if path := strings.TrimSpace(tokenFile); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("read token file: %w", err)
		}
		tok = strings.TrimSpace(string(data))
		if tok == "" {
			return "", fmt.Errorf("token file %s is empty", path)
		}
	} else {
		tok = strings.TrimSpace(os.Getenv("AGENT_CATALOG_TOKEN"))
	}
	if strings.ContainsAny(tok, " \t\r\n") {
		return "", fmt.Errorf("bearer token must not contain whitespace")
	}
	return tok, nil
}

// isLoopbackHost reports whether host is localhost or a literal loopback IP.
// Empty hosts (bind all interfaces) and other hostnames are non-loopback.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateListen(addr, token string) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid --listen %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("invalid --listen %q: missing port", addr)
	}
	if !isLoopbackHost(host) && strings.TrimSpace(token) == "" {
		return fmt.Errorf("refusing to listen on non-loopback address %q without a bearer token (use --token-file FILE or AGENT_CATALOG_TOKEN)", addr)
	}
	return nil
}

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("keygen")
	priv := fs.String("private", "agent-catalog-private.pem", "private key output path (PKCS#8 PEM)")
	pub := fs.String("public", "agent-catalog-public.pem", "public key output path (PKIX PEM)")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, fmt.Errorf("keygen takes no positional arguments (got %q)", fs.Arg(0)))
	}
	keyID, err := sign.GenerateKeypair(*priv, *pub)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Key ID: %s\nPrivate key: %s\nPublic key: %s\n", keyID, *priv, *pub)
	return 0
}

func cmdSign(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("sign")
	var keys repeatable
	fs.Var(&keys, "key", "Ed25519 private key PEM path (required; repeatable: two or more keys write a <file>.sig.json bundle)")
	output := fs.String("output", "", "signature output path (default <file>.sig for one key, <file>.sig.json for two or more keys)")
	fs.StringVar(output, "o", "", "signature output path (alias for --output)")
	nowFlag := fs.String("now", "", "fixed RFC3339 signing time (default now)")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() != 1 {
		return fail(stderr, fmt.Errorf("sign requires exactly one file argument"))
	}
	keyPaths := keys.nonEmpty()
	if len(keyPaths) == 0 {
		return fail(stderr, fmt.Errorf("--key is required"))
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*nowFlag))
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q (want RFC3339): %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	target := fs.Arg(0)
	if len(keyPaths) == 1 {
		sigPath := *output
		if sigPath == "" {
			sigPath = sign.SignaturePath(target)
		}
		sig, err := sign.SignFile(target, keyPaths[0], sigPath, now)
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "Signed %s with key %s; signature written to %s (sha256 %s)\n", target, sig.KeyID, sigPath, sig.SHA256)
		return 0
	}
	bundlePath := *output
	if bundlePath == "" {
		bundlePath = sign.BundlePath(target)
	}
	bundle, err := sign.SignFileBundle(target, keyPaths, bundlePath, now)
	if err != nil {
		return fail(stderr, err)
	}
	ids := make([]string, 0, len(bundle.Signatures))
	for _, s := range bundle.Signatures {
		ids = append(ids, s.KeyID)
	}
	fmt.Fprintf(stdout, "Signed %s with %d keys (%s); signature bundle written to %s (schema %s, sha256 %s)\n",
		target, len(bundle.Signatures), strings.Join(ids, ", "), bundlePath, bundle.Schema, bundle.SHA256)
	return 0
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify")
	var pubKeys repeatable
	fs.Var(&pubKeys, "public-key", "Ed25519 public key PEM path (required; repeatable for multi-signature verification)")
	threshold := fs.Int("threshold", 0, "required number of valid signatures (default: all supplied --public-key values)")
	sigPath := fs.String("sig", "", "signature path (default: <file>.sig.json bundle if present, else <file>.sig)")
	asJSON := fs.Bool("json", false, "emit verification metadata as JSON")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() != 1 {
		return fail(stderr, fmt.Errorf("verify requires exactly one file argument"))
	}
	keys := pubKeys.nonEmpty()
	if len(keys) == 0 {
		return fail(stderr, fmt.Errorf("--public-key is required"))
	}
	if *threshold < 0 || (*threshold > 0 && *threshold > len(keys)) {
		return fail(stderr, fmt.Errorf("invalid --threshold %d: must be between 1 and the number of --public-key values (%d)", *threshold, len(keys)))
	}
	target := fs.Arg(0)
	res, err := sign.VerifyThresholdFile(target, keys, *sigPath, *threshold)
	if err != nil {
		return fail(stderr, err)
	}
	if *asJSON {
		return printJSON(stdout, res, stderr)
	}
	fmt.Fprintf(stdout, "OK: signature verified for %s (schema %s, key_id %s, algorithm %s, signed_at %s, sha256 %s, threshold %d-of-%d, verified %d)\n",
		target, res.Schema, res.KeyID, res.Algorithm, firstNonEmpty(res.SignedAt, "-"), res.SHA256, res.Required, res.KeysSupplied, len(res.VerifiedKeyIDs))
	return 0
}

func cmdRotate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("rotate")
	oldKey := fs.String("old-key", "", "current Ed25519 private key PEM used to verify the existing signature (required)")
	newKey := fs.String("new-key", "", "replacement Ed25519 private key PEM used to re-sign (required)")
	nowFlag := fs.String("now", "", "fixed RFC3339 signing time (default now)")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	files := fs.Args()
	if len(files) == 0 {
		return fail(stderr, fmt.Errorf("rotate requires at least one signed file"))
	}
	if strings.TrimSpace(*oldKey) == "" || strings.TrimSpace(*newKey) == "" {
		return fail(stderr, fmt.Errorf("rotate requires --old-key OLD.pem and --new-key NEW.pem"))
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*nowFlag))
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q (want RFC3339): %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	bundles, err := sign.RotateFiles(files, *oldKey, *newKey, now)
	if err != nil {
		return fail(stderr, err)
	}
	for i, f := range files {
		b := bundles[i]
		ids := make([]string, 0, len(b.Signatures))
		for _, s := range b.Signatures {
			ids = append(ids, s.KeyID)
		}
		fmt.Fprintf(stdout, "Rotated %s: re-signed with %s; bundle %s lists %d signature(s) [%s] (sha256 %s)\n",
			f, firstSignatureKeyID(b, *newKey), sign.BundlePath(f), len(b.Signatures), strings.Join(ids, ", "), b.SHA256)
	}
	return 0
}

// firstSignatureKeyID is a small helper for rotate output; it returns the key
// ID recorded for the newest signature when available.
func firstSignatureKeyID(b sign.SignatureBundle, newKeyPath string) string {
	priv, err := sign.LoadPrivateKey(newKeyPath)
	if err != nil {
		return "unknown"
	}
	return sign.KeyID(priv.Public().(ed25519.PublicKey))
}

// cmdCheck is the CI expiry gate: it reports expired and soon-expiring
// attestations and exits 2 when expired entries exist and --fail-on-expired is
// set (1 on usage/IO errors).
func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("check")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file")
	expiringWithin := fs.Int("expiring-within", 0, "also report attestations expiring within DAYS days (0 = only expired)")
	failOnExpired := fs.Bool("fail-on-expired", false, "exit 2 when any attestation is expired")
	nowFlag := fs.String("now", "", "fixed RFC3339 reference time (default now)")
	outFmt := fs.String("out", "text", "output format: text | json")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, fmt.Errorf("check takes no positional arguments (got %q)", fs.Arg(0)))
	}
	if *expiringWithin < 0 {
		return fail(stderr, fmt.Errorf("invalid --expiring-within %d: must be >= 0", *expiringWithin))
	}
	now, err := parseNowFlag(*nowFlag)
	if err != nil {
		return fail(stderr, err)
	}
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	cutoff := ""
	if *expiringWithin > 0 {
		cutoff = catalog.ExpiringDate(now, *expiringWithin)
	}
	rep, err := c.ExpiryAt(now, cutoff)
	if err != nil {
		return fail(stderr, err)
	}
	switch strings.ToLower(strings.TrimSpace(*outFmt)) {
	case "text":
		fmt.Fprint(stdout, renderExpiryText(rep))
	case "json":
		if code := printJSON(stdout, rep, stderr); code != 0 {
			return code
		}
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want text or json)", *outFmt))
	}
	if *failOnExpired && rep.ExpiredCount > 0 {
		return 2
	}
	return 0
}

// parseNowFlag parses an optional --now RFC3339 flag (empty = current UTC time).
func parseNowFlag(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Now().UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --now %q (want RFC3339): %w", raw, err)
	}
	return t.UTC(), nil
}

// renderExpiryText renders an ExpiryReport as deterministic text lines.
func renderExpiryText(rep catalog.ExpiryReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "expiry check: today=%s", rep.Today)
	if rep.ExpiringBefore != "" {
		fmt.Fprintf(&b, " expiring_before=%s", rep.ExpiringBefore)
	}
	fmt.Fprintf(&b, " expired=%d expiring=%d valid=%d total=%d\n", rep.ExpiredCount, rep.ExpiringCount, rep.ValidCount, rep.Total)
	for _, e := range rep.Expired {
		fmt.Fprintf(&b, "  EXPIRED  %s %s expires=%s days_left=%d owner=%s\n", e.Kind, e.ID, e.Expires, e.DaysLeft, firstNonEmpty(e.Owner, "-"))
	}
	for _, e := range rep.Expiring {
		fmt.Fprintf(&b, "  EXPIRING %s %s expires=%s days_left=%d owner=%s\n", e.Kind, e.ID, e.Expires, e.DaysLeft, firstNonEmpty(e.Owner, "-"))
	}
	return b.String()
}

// cmdNotify posts an attestation expiry summary to a generic webhook.
func cmdNotify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("notify")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file")
	webhookURL := fs.String("webhook-url", "", "generic webhook URL to POST the JSON summary to (http/https; required)")
	expiringBefore := fs.Int("expiring-before", 7, "also report attestations expiring within DAYS days (0 = only expired)")
	includeStats := fs.Bool("stats", true, "include the full catalog stats summary in the payload (--stats=false to omit)")
	tokenFile := fs.String("token-file", "", "file containing a bearer token sent as Authorization: Bearer (never logged)")
	dryRun := fs.Bool("dry-run", false, "print the JSON payload instead of sending it")
	failOnExpired := fs.Bool("fail-on-expired", false, "exit 2 after delivering when any attestation is expired")
	nowFlag := fs.String("now", "", "fixed RFC3339 reference time (default now)")
	timeout := fs.Duration("timeout", notify.DefaultTimeout, "per-attempt HTTP timeout")
	attempts := fs.Int("attempts", notify.DefaultAttempts, "total delivery attempts on transient failures (1-10)")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, fmt.Errorf("notify takes no positional arguments (got %q)", fs.Arg(0)))
	}
	if *expiringBefore < 0 {
		return fail(stderr, fmt.Errorf("invalid --expiring-before %d: must be >= 0 days", *expiringBefore))
	}
	if *attempts < 1 || *attempts > 10 {
		return fail(stderr, fmt.Errorf("invalid --attempts %d: must be between 1 and 10", *attempts))
	}
	if *timeout <= 0 {
		return fail(stderr, fmt.Errorf("invalid --timeout %s: must be positive", *timeout))
	}
	now, err := parseNowFlag(*nowFlag)
	if err != nil {
		return fail(stderr, err)
	}
	url := strings.TrimSpace(*webhookURL)
	if url == "" {
		return fail(stderr, fmt.Errorf("--webhook-url URL is required"))
	}
	if err := notify.ValidateURL(url); err != nil {
		return fail(stderr, err)
	}
	token := ""
	if path := strings.TrimSpace(*tokenFile); path != "" {
		token, err = notify.ReadTokenFile(path)
		if err != nil {
			return fail(stderr, err)
		}
	}
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	c.Normalize()
	cutoff := ""
	if *expiringBefore > 0 {
		cutoff = catalog.ExpiringDate(now, *expiringBefore)
	}
	rep, err := c.ExpiryAt(now, cutoff)
	if err != nil {
		return fail(stderr, err)
	}
	summary := c.SummaryAt(now)
	payload := notify.BuildPayload(version.Version, rep, summary, *includeStats)
	if *dryRun {
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintln(stdout, string(b))
		if *failOnExpired && rep.ExpiredCount > 0 {
			return 2
		}
		return 0
	}
	res, err := notify.Post(context.Background(), notify.Options{
		URL: url, Token: token, Timeout: *timeout, Attempts: *attempts,
	}, payload)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "notified %s: HTTP %d after %d attempt(s) (expired=%d expiring=%d status=%s)\n",
		redactURL(url), res.StatusCode, res.Attempts, rep.ExpiredCount, rep.ExpiringCount, payload.Status)
	if *failOnExpired && rep.ExpiredCount > 0 {
		return 2
	}
	return 0
}

// redactURL drops userinfo, query and fragment from a URL before printing it.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(invalid-url)"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// cmdMerge / cmdFederate merges one or more other agent-catalog/v1 catalogs
// into the target catalog.
func cmdMerge(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("merge")
	catalogPath := fs.String("catalog", defaultCatalogFile, "target catalog JSON file (created if missing)")
	var sources repeatable
	fs.Var(&sources, "source", "another agent-catalog/v1 catalog to merge (repeatable)")
	label := fs.String("label", "", "federation label recorded in provenance (default: each source basename)")
	now := fs.String("now", "", "fixed RFC3339 timestamp for provenance fields")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	srcs := sources.nonEmpty()
	// Positional arguments are accepted as additional source catalogs.
	for _, a := range fs.Args() {
		if s := strings.TrimSpace(a); s != "" {
			srcs = append(srcs, s)
		}
	}
	if len(srcs) == 0 {
		return fail(stderr, fmt.Errorf("merge requires at least one --source OTHER.json (or positional catalog path)"))
	}
	ts := strings.TrimSpace(*now)
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	} else if _, err := time.Parse(time.RFC3339, ts); err != nil {
		return fail(stderr, fmt.Errorf("invalid --now %q: %w", *now, err))
	}
	c, err := loadCatalog(*catalogPath, false)
	if err != nil {
		return fail(stderr, err)
	}
	var total catalog.MergeStats
	for _, src := range srcs {
		st, err := catalog.FederateFile(c, src, *label, ts)
		if err != nil {
			return fail(stderr, fmt.Errorf("%s: %w", src, err))
		}
		total.AgentsAdded += st.AgentsAdded
		total.AgentsUpdated += st.AgentsUpdated
		total.MCPAdded += st.MCPAdded
		total.MCPUpdated += st.MCPUpdated
		total.SkillsAdded += st.SkillsAdded
		total.SkillsUpdated += st.SkillsUpdated
		total.FindingsAdded += st.FindingsAdded
		total.ToolsAdded += st.ToolsAdded
		total.SourcesRecorded += st.SourcesRecorded
		fmt.Fprintf(stdout, "%s: federated agents +%d/~%d mcp +%d/~%d skills +%d/~%d tools +%d findings +%d\n",
			src, st.AgentsAdded, st.AgentsUpdated, st.MCPAdded, st.MCPUpdated, st.SkillsAdded, st.SkillsUpdated, st.ToolsAdded, st.FindingsAdded)
	}
	if err := catalog.Save(c, *catalogPath); err != nil {
		return fail(stderr, err)
	}
	sum := c.Summary()
	fmt.Fprintf(stdout, "catalog %s: agents=%d (+%d) mcp_servers=%d (+%d) skills=%d (+%d) findings +%d tools +%d\n",
		*catalogPath, sum.Agents, total.AgentsAdded, sum.MCPServers, total.MCPAdded, sum.Skills, total.SkillsAdded, total.FindingsAdded, total.ToolsAdded)
	return 0
}
