// Command agent-catalog is a persistent, offline registry of agents, MCP
// servers and skills fed by MCPMap inventories, Agent Identity Graph
// snapshots and agent-preflight reports.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/agent-catalog/internal/catalog"
	"github.com/Amirhosseing/agent-catalog/internal/selftest"
	"github.com/Amirhosseing/agent-catalog/internal/version"
)

const usageText = `agent-catalog — offline registry of agents, MCP servers and skills

Usage:
  agent-catalog import --catalog FILE [--kind auto|mcpmap|aig|agent-preflight] [--now RFC3339] <file...>
  agent-catalog list   --catalog FILE [--kind agent|mcp|skill] [--text Q] [--source S] [--owner O]
                       [--environment E] [--state STATE] [--tag T] [--severity SEV] [--exposed]
                       [--out text|json|markdown] [--output FILE] [--limit N]
  agent-catalog show   --catalog FILE <id>        Show one catalog entry in full
  agent-catalog stats  --catalog FILE [--json]    Summary counts
  agent-catalog export --catalog FILE [--out json|text|markdown|csv] [--output FILE]
  agent-catalog diff   <old-catalog.json> <new-catalog.json> [--out text|json|markdown]
  agent-catalog doctor                            Offline self-test with synthetic fixtures
  agent-catalog version [--json]
  agent-catalog help

Notes:
  * Imports are offline and read-only; they never execute anything from the
    input artifacts. Network access is never used.
  * MCPMap inventories (mcpmap.inventory/v1), AIG snapshots
    (agent-identity-graph/v1) and agent-preflight JSON reports are auto-detected.
  * Entries merge deterministically by identity: external MCP servers and A2A
    agents by URL, local MCP servers by name/command, skills by owner+name.
  * Catalog JSON schema: agent-catalog/v1. Default catalog file: catalog.json.
`

const defaultCatalogFile = "catalog.json"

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

func cmdImport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("import")
	catalogPath := fs.String("catalog", defaultCatalogFile, "catalog JSON file (created if missing)")
	kind := fs.String("kind", "auto", "artifact kind: auto | mcpmap | aig | agent-preflight")
	now := fs.String("now", "", "fixed RFC3339 timestamp for provenance fields")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	files := fs.Args()
	if len(files) == 0 {
		return fail(stderr, fmt.Errorf("import requires at least one artifact file"))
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
	for _, f := range files {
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
	outFmt := fs.String("out", "text", "output format: text | json | markdown")
	output := fs.String("output", "", "write results to file instead of stdout")
	limit := fs.Int("limit", 1000, "maximum results per kind")
	if code, done := parse(fs, args, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return fail(stderr, fmt.Errorf("list takes no positional arguments (got %q)", fs.Arg(0)))
	}
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return fail(stderr, err)
	}
	res := c.Search(catalog.Query{Kind: *kind, Text: *text, Source: *source, Tag: *tag, Owner: *owner, Environment: *environment, Exposed: *exposed, State: *state, Severity: *severity, Limit: *limit})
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
	if code, done := parse(fs, args, stderr); done {
		return code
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
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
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
