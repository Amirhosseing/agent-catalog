package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func example(name string) string { return filepath.Join("..", "..", "examples", name) }

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code = run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func setupCatalog(t *testing.T) (catalogPath, dir string) {
	t.Helper()
	dir = t.TempDir()
	catalogPath = filepath.Join(dir, "catalog.json")
	code, out, errOut := runCLI(t, "import", "--catalog", catalogPath, "--now", "2026-12-18T00:00:00Z",
		example("mcpmap-inventory.json"), example("aig-snapshot.json"), example("agent-preflight-report.json"))
	if code != 0 {
		t.Fatalf("import code=%d stderr=%s stdout=%s", code, errOut, out)
	}
	return catalogPath, dir
}

func TestMetaAndDoctor(t *testing.T) {
	if code, out, _ := runCLI(t); code != 0 || !strings.Contains(out, "agent-catalog") {
		t.Errorf("no args: code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI(t, "help"); code != 0 || !strings.Contains(out, "import --catalog") {
		t.Errorf("help: code=%d", code)
	}
	if code, out, _ := runCLI(t, "version"); code != 0 || !strings.Contains(out, "agent-catalog 0.3.0") {
		t.Errorf("version: code=%d out=%q", code, out)
	}
	code, out, _ := runCLI(t, "version", "--json")
	var v map[string]string
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || v["name"] != "agent-catalog" {
		t.Errorf("version json: code=%d out=%q", code, out)
	}
	if code, _, _ := runCLI(t, "nope"); code != 1 {
		t.Errorf("unknown command code=%d", code)
	}
	code, out, errOut := runCLI(t, "doctor")
	if code != 0 {
		t.Fatalf("doctor code=%d stderr=%s\n%s", code, errOut, out)
	}
	for _, want := range []string{"agent count = 2", "mcp server count = 2", "skill count = 2", "status: OK"} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor missing %q", want)
		}
	}
	// The doctor self-test has 28 assertions (22 from v0.2 plus 6 Track C checks).
	if n := strings.Count(out, "  PASS  "); n != 28 {
		t.Errorf("doctor PASS count = %d, want 28", n)
	}
	if strings.Contains(out, "  FAIL  ") {
		t.Errorf("doctor reported a failing assertion:\n%s", out)
	}
}

func TestImportListShowStatsExportDiff(t *testing.T) {
	catalogPath, dir := setupCatalog(t)
	// Import summary agrees with doctor counts.
	code, out, errOut := runCLI(t, "import", "--catalog", catalogPath, "--now", "2026-12-18T01:00:00Z", example("mcpmap-inventory.json"))
	if code != 0 {
		t.Fatalf("re-import code=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "agents +0") || !strings.Contains(out, "mcp +0") || !strings.Contains(out, "skills +0") {
		t.Errorf("re-import should add nothing: %s", out)
	}

	code, out, _ = runCLI(t, "stats", "--catalog", catalogPath, "--json")
	var stats struct {
		Summary struct {
			Agents          int `json:"agents"`
			MCPServers      int `json:"mcp_servers"`
			Skills          int `json:"skills"`
			Findings        int `json:"findings"`
			InternetExposed int `json:"internet_exposed"`
		} `json:"summary"`
		Sources int `json:"sources"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &stats) != nil || stats.Summary.Agents != 2 || stats.Summary.MCPServers != 2 || stats.Summary.Skills != 2 || stats.Summary.Findings != 2 || stats.Summary.InternetExposed != 2 || stats.Sources != 3 {
		t.Errorf("stats json code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "stats", "--catalog", catalogPath)
	if code != 0 || !strings.Contains(out, "Agents: 2") || !strings.Contains(out, "MCP servers: 2") || !strings.Contains(out, "Skills: 2") || !strings.Contains(out, "Mcpmap") && !strings.Contains(out, "mcpmap=1") {
		t.Errorf("stats text: code=%d\n%s", code, out)
	}

	// list filters and formats.
	code, out, _ = runCLI(t, "list", "--catalog", catalogPath, "--text", "docs", "--out", "json")
	var qr struct {
		MCPServers []struct {
			ID     string `json:"id"`
			Server string `json:"server_name"`
			Tools  []any  `json:"tools"`
		} `json:"mcp_servers"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &qr) != nil || len(qr.MCPServers) != 1 || qr.MCPServers[0].ID != "mcp:https://mcp.example.test/mcp" || qr.MCPServers[0].Server != "docs" || len(qr.MCPServers[0].Tools) != 2 {
		t.Errorf("list json: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "list", "--catalog", catalogPath, "--kind", "skill", "--out", "markdown")
	if code != 0 || !strings.Contains(out, "## Skills") || !strings.Contains(out, "deploy") || !strings.Contains(out, "release-notes") {
		t.Errorf("list markdown: code=%d\n%s", code, out)
	}
	code, out, _ = runCLI(t, "list", "--catalog", catalogPath, "--exposed")
	if code != 0 || !strings.Contains(out, "Agents:") || !strings.Contains(out, "MCP servers:") || strings.Contains(out, "local-lint") {
		t.Errorf("list exposed: code=%d\n%s", code, out)
	}
	code, out, _ = runCLI(t, "list", "--catalog", catalogPath, "--kind", "mcp", "--tag", "search_docs")
	if code != 0 || !strings.Contains(out, "docs") || strings.Contains(out, "local-lint") {
		t.Errorf("list tag/tool filter: code=%d\n%s", code, out)
	}
	listOut := filepath.Join(dir, "list.md")
	if code, _, _ := runCLI(t, "list", "--catalog", catalogPath, "--out", "markdown", "--output", listOut); code != 0 {
		t.Errorf("list file output code=%d", code)
	} else if data, err := os.ReadFile(listOut); err != nil || !strings.Contains(string(data), "# Agent catalog") {
		t.Errorf("list file content: %v", err)
	}
	if code, _, _ := runCLI(t, "list", "--catalog", catalogPath, "--out", "xml"); code != 1 {
		t.Errorf("list bad out code=%d", code)
	}
	if code, _, _ := runCLI(t, "list", "--catalog", filepath.Join(dir, "missing.json")); code != 1 {
		t.Errorf("list missing catalog code=%d", code)
	}
	if code, _, _ := runCLI(t, "list", "--catalog", catalogPath, "extra"); code != 1 {
		t.Errorf("list positional code=%d", code)
	}

	// show.
	code, out, _ = runCLI(t, "show", "--catalog", catalogPath, "mcp:https://mcp.example.test/mcp")
	if code != 0 || !strings.Contains(out, `"server_name": "docs"`) || !strings.Contains(out, `"unauthenticated"`) {
		t.Errorf("show mcp: code=%d out=%s", code, out)
	}
	code, out, _ = runCLI(t, "show", "--catalog", catalogPath, "agent:release-agent")
	if code != 0 || !strings.Contains(out, `"claude-code"`) || !strings.Contains(out, "mcp/remote-plain-http") {
		t.Errorf("show agent: code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI(t, "show", "--catalog", catalogPath, "nope"); code != 1 {
		t.Errorf("show missing id code=%d", code)
	}
	if code, _, _ := runCLI(t, "show", "--catalog", catalogPath); code != 1 {
		t.Errorf("show no id code=%d", code)
	}

	// export formats.
	code, out, _ = runCLI(t, "export", "--catalog", catalogPath, "--out", "csv")
	if code != 0 || !strings.HasPrefix(out, "kind,id,name,source,owner,environment,url,transport,state,auth,exposed,tools,skills,findings\n") || !strings.Contains(out, "mcp:https://mcp.example.test/mcp") {
		t.Errorf("export csv: code=%d out=%s", code, out)
	}
	for _, format := range []string{"json", "text", "markdown"} {
		if code, out, errOut := runCLI(t, "export", "--catalog", catalogPath, "--out", format); code != 0 || strings.TrimSpace(out) == "" {
			t.Errorf("export %s: code=%d stderr=%s", format, code, errOut)
		}
	}
	if code, _, _ := runCLI(t, "export", "--catalog", catalogPath, "--out", "yaml"); code != 1 {
		t.Errorf("export bad format code=%d", code)
	}

	// diff identical catalogs => 0, different => exit 2.
	sameCopy := filepath.Join(dir, "same.json")
	if data, err := os.ReadFile(catalogPath); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(sameCopy, data, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runCLI(t, "diff", catalogPath, sameCopy)
	if code != 0 || !strings.Contains(out, "no differences") {
		t.Errorf("diff same: code=%d out=%q", code, out)
	}
	smallPath := filepath.Join(dir, "small.json")
	if code, _, errOut := runCLI(t, "import", "--catalog", smallPath, example("mcpmap-inventory.json")); code != 0 {
		t.Fatalf("import small code=%d stderr=%s", code, errOut)
	}
	code, out, _ = runCLI(t, "diff", catalogPath, smallPath)
	if code != 2 || !strings.Contains(out, "changed") && !strings.Contains(out, "added") && !strings.Contains(out, "removed") {
		t.Errorf("diff changed text: code=%d out=%q", code, out)
	}
	code, out, _ = runCLI(t, "diff", catalogPath, smallPath, "--out", "json")
	if code != 2 || !strings.Contains(out, `"agents_`) && !strings.Contains(out, `"mcp_servers_`) {
		t.Errorf("diff changed json: code=%d out=%s", code, out)
	}
	if code, _, _ := runCLI(t, "diff", catalogPath); code != 1 {
		t.Errorf("diff one arg code=%d", code)
	}
	if code, _, _ := runCLI(t, "diff", catalogPath, filepath.Join(dir, "missing.json")); code != 1 {
		t.Errorf("diff missing file code=%d", code)
	}

	// import error paths.
	if code, _, _ := runCLI(t, "import", "--catalog", catalogPath); code != 1 {
		t.Errorf("import no files code=%d", code)
	}
	if code, _, _ := runCLI(t, "import", "--catalog", catalogPath, "--now", "bad", example("mcpmap-inventory.json")); code != 1 {
		t.Errorf("import bad now code=%d", code)
	}
	if code, _, _ := runCLI(t, "import", "--catalog", catalogPath, "--kind", "unknown", example("mcpmap-inventory.json")); code != 1 {
		t.Errorf("import bad kind code=%d", code)
	}
	if code, _, _ := runCLI(t, "import", "--catalog", catalogPath, filepath.Join(dir, "missing.json")); code != 1 {
		t.Errorf("import missing file code=%d", code)
	}
}
