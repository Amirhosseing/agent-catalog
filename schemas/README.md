# Agent Catalog schemas

| Schema id | File | JSON Schema |
|---|---|---|
| `agent-catalog/v1` | [`agent-catalog.v1.schema.json`](agent-catalog.v1.schema.json) | Draft 2020-12 |

Canonical `$id`:
`https://github.com/Amirhosseing/agent-catalog/blob/main/schemas/agent-catalog.v1.schema.json`

## What it describes

The persisted catalog document (`--catalog catalog.json` written by `import` / `annotate`) and
the `export --out json` output, which have the same shape:

```json
{
  "schema": "agent-catalog/v1",
  "generated_at": "...",
  "updated_at": "...",
  "sources": [],
  "agents": [],
  "mcp_servers": [],
  "skills": []
}
```

`list --out json`, `stats --json`, `diff --out json`, `check --out json`, `notify` payloads
(`agent-catalog.expiry-notification/v1`) and the server's `/api/entries` use separate response
envelopes that embed the same `agents` / `mcp_servers` / `skills` entry objects; those entry
objects are defined in `$defs` here. Detached signatures (`agent-catalog.signature/v1` single
sidecars and `agent-catalog.signatures/v1` multi-signature bundles) and imported source artifacts
(`mcpmap.inventory/v1`, `agent-identity-graph/v1`, `agentir.case/v1`, agent-preflight reports,
CycloneDX 1.5/1.6 BOMs) have their own formats and are not described by this schema.

Top-level `schema`, `agents`, `mcp_servers` and `skills` are always present (arrays may be empty).
All other fields are optional and omitted when empty. `attributes` is the only open-ended object
(importer-specific metadata); every other object is closed because `agent-catalog` loads catalogs
with `DisallowUnknownFields`.

## Compatibility policy

- The schema id stays `agent-catalog/v1` while changes are additive: new optional fields may be
  added to entries or to the top level (for example `attestation` was added in v0.2.0, and
  `sources[].label` in v0.3.0). Additive enum values for open vocabularies are also allowed within
  v1: v0.3.0 added `cyclonedx` and `federated` to `sources[].kind` and observation `source`,
  `cyclonedx` to entry `source`, `model`/`dataset`/`library`/`framework` to skill `kind`, and made
  agent `kind` a free-form string (CycloneDX component types such as `application` or `service`).
  Existing catalogs remain valid.
- Removing or renaming a field, changing a field's type or meaning, or making an optional field
  required is a breaking change and requires a new schema id (for example `agent-catalog/v2`).
- Consumers should ignore unknown properties and not treat `attributes` keys as stable API.
- Because the Go loader is strict, the schema sets `additionalProperties: false` on catalog
  objects: a document with unknown properties is both invalid against this schema and rejected by
  the tool. Use a newer `agent-catalog` release if a catalog uses newer additive fields.

## Example fixture

[`testdata/catalog.json`](testdata/catalog.json) is a deterministic catalog produced offline from
the synthetic `examples/` artifacts (import MCPMap, AIG, agent-preflight, AgentIR and CycloneDX
AI-BOM examples, annotate one MCP server, then `export --out json`):

```sh
agent-catalog import --catalog catalog.json --now 2026-12-22T00:00:00Z \
  examples/mcpmap-inventory.json examples/aig-snapshot.json \
  examples/agent-preflight-report.json examples/agentir-manifest.json examples/ai-bom.cdx.json
agent-catalog annotate --catalog catalog.json 'mcp:https://mcp.example.test/mcp' \
  --owner platform-sec --expires 2026-12-31 --note "annual review" --now 2026-12-22T00:00:00Z
```

## Validation in CI

`internal/schemacheck` contains a small stdlib-only JSON Schema validator (type, required,
properties, items, enum, const, pattern, minimum, maximum, minLength/maxLength,
additionalProperties, anyOf/oneOf, `$defs` + local `$ref`) and tests that:

1. validate the committed `schemas/testdata/catalog.json` against the published schema;
2. build a fresh catalog from `examples/` (including `ai-bom.cdx.json`) through `internal/catalog`
   and validate the freshly marshaled document against the schema, including CycloneDX-derived
   `source`/`kind` values;
3. federate another catalog with `internal/catalog.FederateFile` and validate the merged document
   (`kind: "federated"`, `sources[].label`, `federated` observations);
4. check that the schema rejects malformed documents (wrong schema id, missing required fields,
   unknown properties, bad enums/patterns/types).

These run as part of `go test ./...` in the normal CI and release workflows, so schema drift fails
the build. When you add an additive field to a catalog struct in `internal/catalog/model.go`,
update `schemas/agent-catalog.v1.schema.json`, regenerate `testdata/catalog.json` if useful, and
add negative cases as appropriate.
