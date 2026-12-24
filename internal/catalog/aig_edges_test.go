package catalog

import "testing"

// Regression: an AIG snapshot whose edges reference nodes that are not present
// must not panic (index out of range when the snapshot has no nodes at all, or
// nil MergeStats dereference when a dangling "exposes" edge resolves to node 0).
func TestImportAIGDanglingEdgesDoNotPanic(t *testing.T) {
	cases := []struct {
		name string
		aig  string
	}{
		{
			name: "no nodes, one edge",
			aig:  `{"schema":"agent-identity-graph/v1","nodes":[],"edges":[{"type":"exposes","from":"nope","to":"also-nope"}]}`,
		},
		{
			name: "node 0 is an MCPServer, exposes edge has unknown from",
			aig: `{"schema":"agent-identity-graph/v1","nodes":[
				{"id":"srv1","type":"MCPServer","name":"srv"},
				{"id":"t1","type":"Tool","name":"t"}
			],"edges":[{"type":"exposes","from":"ghost","to":"t1"}]}`,
		},
		{
			name: "uses edge with unknown endpoints",
			aig: `{"schema":"agent-identity-graph/v1","nodes":[
				{"id":"a1","type":"Agent","name":"agent"}
			],"edges":[
				{"type":"uses","from":"a1","to":"missing"},
				{"type":"uses","from":"missing","to":"a1"}
			]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("ImportBytes panicked: %v", r)
				}
			}()
			c := &Catalog{}
			if _, err := ImportBytes(c, []byte(tc.aig), "aig", "snapshot.json", "2026-01-01T00:00:00Z"); err != nil {
				t.Fatalf("ImportBytes returned error: %v", err)
			}
		})
	}
}

// A well-formed AIG snapshot must still import its edges after the dangling-edge
// guard was added.
func TestImportAIGValidEdgesStillWork(t *testing.T) {
	c := &Catalog{}
	if _, err := ImportBytes(c, []byte(testAIG), "aig", "aig.json", "2026-01-01T00:00:00Z"); err != nil {
		t.Fatalf("import aig: %v", err)
	}
	var foundMCP, foundTool bool
	for _, m := range c.MCPServers {
		if m.Source == "aig" {
			foundMCP = true
			for _, tool := range m.Tools {
				if tool.Name == "search_docs" {
					foundTool = true
				}
			}
		}
	}
	if !foundMCP {
		t.Fatalf("expected an aig-sourced MCP server, got %+v", c.MCPServers)
	}
	if !foundTool {
		t.Fatalf("expected the exposes edge to attach tool search_docs, got %+v", c.MCPServers)
	}
}
