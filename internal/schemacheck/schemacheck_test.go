package schemacheck

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Amirhosseing/agent-catalog/internal/catalog"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func schemaPath(t *testing.T) string {
	return filepath.Join(repoRoot(t), "schemas", "agent-catalog.v1.schema.json")
}

func TestCatalogFixtureMatchesSchema(t *testing.T) {
	fixture := filepath.Join(repoRoot(t), "schemas", "testdata", "catalog.json")
	if err := Validate(schemaPath(t), fixture); err != nil {
		t.Fatalf("committed catalog fixture does not match schema: %v", err)
	}
}

// TestFreshCatalogFromExamplesMatchesSchema builds a catalog from the committed
// example artifacts using the same library path as the CLI and validates the
// freshly marshaled document against the published schema.
func TestFreshCatalogFromExamplesMatchesSchema(t *testing.T) {
	root := repoRoot(t)
	c := catalog.New()
	const now = "2026-12-22T00:00:00Z"
	for _, name := range []string{"mcpmap-inventory.json", "aig-snapshot.json", "agent-preflight-report.json", "agentir-manifest.json"} {
		rel := "examples/" + name
		data, err := os.ReadFile(filepath.Join(root, "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		kind := catalog.DetectKind(data)
		if kind == "" {
			t.Fatalf("%s: could not detect kind", name)
		}
		if _, err := catalog.ImportBytes(c, data, kind, rel, now); err != nil {
			t.Fatalf("%s: import: %v", name, err)
		}
		sum := sha256.Sum256(data)
		c.AddSource(catalog.SourceRecord{Kind: kind, Path: rel, ImportedAt: now, SHA256: hex.EncodeToString(sum[:])})
		c.UpdatedAt = now
		if c.GeneratedAt == "" {
			c.GeneratedAt = now
		}
		c.Normalize()
	}
	if _, err := c.Annotate([]string{"mcp:https://mcp.example.test/mcp"}, catalog.Annotation{
		Owner: "platform-sec", Expires: "2026-12-31", Note: "annual review", Now: now,
	}); err != nil {
		t.Fatalf("annotate: %v", err)
	}
	doc, err := catalog.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	schema, err := os.ReadFile(schemaPath(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBytes(schema, doc); err != nil {
		t.Fatalf("fresh catalog document does not match schema: %v", err)
	}
	// The same document must also round-trip through the strict loader.
	if _, err := catalog.LoadBytes(doc); err != nil {
		t.Fatalf("fresh catalog does not load: %v", err)
	}
}

func TestCatalogSchemaRejectsInvalidDocuments(t *testing.T) {
	root := repoRoot(t)
	schemaBytes, err := os.ReadFile(schemaPath(t))
	if err != nil {
		t.Fatal(err)
	}
	fixtureBytes, err := os.ReadFile(filepath.Join(root, "schemas", "testdata", "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema any
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		t.Fatal(err)
	}
	agent := func(doc map[string]any, i int) map[string]any {
		return doc["agents"].([]any)[i].(map[string]any)
	}
	mcp := func(doc map[string]any, i int) map[string]any {
		return doc["mcp_servers"].([]any)[i].(map[string]any)
	}
	cases := []struct {
		name    string
		mutate  func(doc map[string]any)
		wantErr string
	}{
		{"missing schema", func(d map[string]any) { delete(d, "schema") }, `missing required property "schema"`},
		{"wrong schema", func(d map[string]any) { d["schema"] = "agent-catalog/v2" }, "expected const"},
		{"unknown top-level property", func(d map[string]any) { d["extra"] = true }, `unknown property "extra"`},
		{"missing agents", func(d map[string]any) { delete(d, "agents") }, `missing required property "agents"`},
		{"agents wrong type", func(d map[string]any) { d["agents"] = "none" }, "expected type array"},
		{"unknown agent kind", func(d map[string]any) { agent(d, 0)["kind"] = "alien" }, "is not one of"},
		{"unknown severity", func(d map[string]any) {
			agent(d, 3)["findings"].([]any)[0].(map[string]any)["severity"] = "catastrophic"
		}, "is not one of"},
		{"tool hint wrong type", func(d map[string]any) {
			mcp(d, 0)["tools"].([]any)[0].(map[string]any)["destructive_hint"] = "yes"
		}, "expected type boolean"},
		{"bad expiry pattern", func(d map[string]any) {
			mcp(d, 0)["attestation"].(map[string]any)["expires"] = "31-12-2026"
		}, "does not match pattern"},
		{"bad attestation timestamp type", func(d map[string]any) {
			mcp(d, 0)["attestation"].(map[string]any)["updated_at"] = 12
		}, "expected type string"},
		{"unknown mcp property", func(d map[string]any) { mcp(d, 0)["surprise"] = 1 }, `unknown property "surprise"`},
		{"bad sha256 pattern", func(d map[string]any) {
			d["sources"].([]any)[0].(map[string]any)["sha256"] = "xyz"
		}, "does not match pattern"},
		{"empty id", func(d map[string]any) { agent(d, 0)["id"] = "" }, "less than minLength"},
		{"unknown source kind", func(d map[string]any) {
			d["sources"].([]any)[0].(map[string]any)["kind"] = "manual"
		}, "is not one of"},
		{"unknown transport", func(d map[string]any) { mcp(d, 0)["transport"] = "carrier-pigeon" }, "is not one of"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(fixtureBytes, &doc); err != nil {
				t.Fatal(err)
			}
			tc.mutate(doc)
			err := ValidateValues(schema, doc)
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestValidatorKeywords(t *testing.T) {
	cases := []struct {
		name    string
		schema  string
		doc     string
		wantErr string
	}{
		{"type union accepts null", `{"type":["string","null"]}`, `null`, ""},
		{"type union rejects number", `{"type":["string","null"]}`, `3`, "expected type string or null"},
		{"nested properties and required", `{"type":"object","required":["a"],"properties":{"a":{"type":"object","required":["b"],"properties":{"b":{"type":"integer"}}}}}`, `{"a":{"b":2}}`, ""},
		{"missing nested required", `{"type":"object","required":["a"],"properties":{"a":{"type":"object","required":["b"]}}}`, `{"a":{}}`, `$.a: missing required property "b"`},
		{"non-integer is not integer", `{"type":"object","properties":{"n":{"type":"integer"}}}`, `{"n":1.5}`, "expected type integer, got number"},
		{"items error path", `{"type":"array","items":{"type":"string"}}`, `["a",2]`, "$[1]: expected type string"},
		{"enum", `{"enum":["a","b"]}`, `"c"`, "is not one of"},
		{"const", `{"const":"x"}`, `"y"`, "expected const"},
		{"pattern", `{"type":"string","pattern":"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"}`, `"2026-12-26"`, ""},
		{"pattern mismatch", `{"type":"string","pattern":"^[0-9]{4}$"}`, `"20261"`, "does not match pattern"},
		{"minLength", `{"type":"string","minLength":2}`, `"a"`, "less than minLength"},
		{"maxLength", `{"type":"string","maxLength":2}`, `"abc"`, "greater than maxLength"},
		{"minimum and maximum", `{"type":"number","minimum":1,"maximum":5}`, `3`, ""},
		{"below minimum", `{"type":"number","minimum":1}`, `0.5`, "less than minimum"},
		{"above maximum", `{"type":"number","maximum":5}`, `6`, "greater than maximum"},
		{"additionalProperties true allows extras", `{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":true}`, `{"a":"x","b":1}`, ""},
		{"additionalProperties false rejects extras", `{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":false}`, `{"a":"x","b":1}`, `unknown property "b"`},
		{"additionalProperties schema checks extras", `{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":{"type":"number"}}`, `{"a":"x","b":"nope"}`, "$.b: expected type number"},
		{"anyOf match", `{"anyOf":[{"type":"string"},{"type":"boolean"}]}`, `true`, ""},
		{"anyOf mismatch", `{"anyOf":[{"type":"string"},{"type":"boolean"}]}`, `1`, "does not match any schema in anyOf"},
		{"oneOf exactly one", `{"oneOf":[{"type":"number"},{"type":"string"}]}`, `1.5`, ""},
		{"oneOf too many", `{"oneOf":[{"type":"number"},{"type":"integer"}]}`, `2`, "matches 2 schemas in oneOf"},
		{"oneOf none", `{"oneOf":[{"type":"string"},{"type":"boolean"}]}`, `1`, "matches 0 schemas in oneOf"},
		{"local ref through defs", `{"$defs":{"node":{"type":"object","required":["v"],"properties":{"v":{"$ref":"#/$defs/leaf"}}},"leaf":{"type":"string","enum":["ok"]}},"$ref":"#/$defs/node"}`, `{"v":"ok"}`, ""},
		{"local ref rejects bad leaf", `{"$defs":{"node":{"type":"object","required":["v"],"properties":{"v":{"$ref":"#/$defs/leaf"}}},"leaf":{"type":"string","enum":["ok"]}},"$ref":"#/$defs/node"}`, `{"v":"no"}`, "$.v: value"},
		{"unresolved ref", `{"$ref":"#/$defs/missing"}`, `{}`, "unresolved $ref"},
		{"non-local ref", `{"$ref":"https://example.test/s.json"}`, `{}`, "unsupported non-local $ref"},
		{"unknown keywords ignored", `{"type":"object","description":"d","x-custom":1,"properties":{"a":{"type":"string","format":"date-time"}}}`, `{"a":"anything"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateBytes([]byte(tc.schema), []byte(tc.doc))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestValidateFileErrors(t *testing.T) {
	dir := t.TempDir()
	schema := filepath.Join(dir, "schema.json")
	doc := filepath.Join(dir, "doc.json")
	if err := os.WriteFile(schema, []byte(`{"type":"object","required":["x"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(doc, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Validate(schema, doc); err == nil || !strings.Contains(err.Error(), `missing required property "x"`) {
		t.Fatalf("Validate() = %v, want missing-required error", err)
	}
	if err := Validate(filepath.Join(dir, "absent.json"), doc); err == nil || !strings.Contains(err.Error(), "read schema") {
		t.Fatalf("Validate(missing schema) = %v", err)
	}
	if err := ValidateBytes([]byte(`{bad`), []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "parse schema") {
		t.Fatalf("ValidateBytes(bad schema) = %v", err)
	}
	if err := ValidateBytes([]byte(`{}`), []byte(`{bad`)); err == nil || !strings.Contains(err.Error(), "parse document") {
		t.Fatalf("ValidateBytes(bad document) = %v", err)
	}
}
