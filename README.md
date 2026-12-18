# Agent Catalog

**One offline, persistent registry for agents, MCP servers and skills — fed by MCPMap, Agent Identity Graph and agent-preflight.**

[![CI](https://github.com/Amirhosseing/agent-catalog/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agent-catalog/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agent-catalog)](https://github.com/Amirhosseing/agent-catalog/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#limits-and-roadmap)

The other tools in the Agent Security Stack produce **per-scan** facts: an MCPMap inventory, an AIG snapshot, an agent-preflight report. Agent Catalog turns those into a **merged, queryable, versionable catalog** of:

- **MCP servers** — external endpoints discovered by MCPMap, internal graph nodes from AIG, local MCP configs from agent-preflight; with transport, auth, state, server version, tools, exposure and linked findings.
- **Agents** — external A2A agents from MCPMap, graph agents from AIG, coding-agent targets from agent-preflight; with harness, owner, environment, linked MCP servers, skills and findings.
- **Skills** — A2A agent-card skills (name, description, tags, examples) from MCPMap and skill declarations from agent-preflight reports.

No cloud credentials, no network calls, and no execution of imported content. Catalog JSON is deterministic and diffs cleanly.

---

## Quick start

Requires Go **1.27.5+** and has **zero third-party dependencies**.

```sh
git clone https://github.com/Amirhosseing/agent-catalog.git
cd agent-catalog
go build -o bin/agent-catalog ./cmd/agent-catalog

# Offline self-test: imports synthetic MCPMap + AIG + agent-preflight fixtures
./bin/agent-catalog doctor

# Import the included examples into a persistent catalog
./bin/agent-catalog import --catalog catalog.json \
  examples/mcpmap-inventory.json examples/aig-snapshot.json examples/agent-preflight-report.json

# Browse and query
./bin/agent-catalog stats --catalog catalog.json
./bin/agent-catalog list --catalog catalog.json
./bin/agent-catalog list --catalog catalog.json --kind mcp --text docs
./bin/agent-catalog list --catalog catalog.json --exposed
./bin/agent-catalog list --catalog catalog.json --kind skill --out markdown
./bin/agent-catalog show --catalog catalog.json 'mcp:https://mcp.example.test/mcp'

# Export and compare catalog versions
./bin/agent-catalog export --catalog catalog.json --out csv --output agents.csv
./bin/agent-catalog export --catalog catalog.json --out json --output catalog-export.json
./bin/agent-catalog diff old-catalog.json new-catalog.json --out markdown
```

On Windows PowerShell, use `.\bin\agent-catalog.exe`.

The test fixtures above come from the real formats of the sibling tools, so the same commands work on artifacts you generate:

```sh
# MCPMap inventory (scan/plan with --save-inventory)
mcpmap scan --scope scope.yaml --active --save-inventory mcpmap-inventory.json
# Agent Identity Graph snapshot (aig build -o snapshot.json)
aig build --github ... --aws ... --mcpmap mcpmap-inventory.json -o aig-snapshot.json
# agent-preflight JSON report (agent-preflight check -out json)
agent-preflight check -path . -out json > preflight-report.json

agent-catalog import --catalog catalog.json mcpmap-inventory.json aig-snapshot.json preflight-report.json
```

---

## Commands

| Command | Purpose |
|---|---|
| `agent-catalog import --catalog FILE [--kind auto\|mcpmap\|aig\|agent-preflight] [--now RFC3339] <file...>` | Import one or more artifacts into the catalog (created if missing); prints added/updated counts per file |
| `agent-catalog list --catalog FILE [filters] [--out text\|json\|markdown] [--output FILE] [--limit N]` | Query agents, MCP servers and skills |
| `agent-catalog show --catalog FILE <id>` | Show one full catalog entry as JSON (agent, MCP server or skill) |
| `agent-catalog stats --catalog FILE [--json]` | Summary counts (`--json` emits `{agents, mcp_servers, skills}` shape under `summary` plus source counts) |
| `agent-catalog export --catalog FILE [--out json\|text\|markdown\|csv] [--output FILE]` | Export the catalog |
| `agent-catalog diff <old> <new> [--out text\|json\|markdown]` | Compare two catalog versions; exit `2` when they differ |
| `agent-catalog doctor` | Offline self-test over synthetic fixtures |
| `agent-catalog version [--json]` | Print version |
| `agent-catalog help` | Usage |

Flags may appear before or after positional arguments.

### `list` filters

| Flag | Meaning |
|---|---|
| `--kind agent\|mcp\|skill` | Restrict to one entity kind (`mcp_server`/`mcpserver` accepted as aliases for `mcp`) |
| `--text Q` | Substring search over IDs, names, URLs, owners, harnesses, tools, skills, tags, descriptions |
| `--source mcpmap\|aig\|agent-preflight` | Filter by source (entries merged from multiple sources match any recorded source) |
| `--owner O` | Filter by owner (agents/MCP: `owner`; skills: owning agent name) |
| `--environment E` | Filter by environment (e.g. `prod`, from AIG/graph data) |
| `--state STATE` | MCP server state (`candidate`, `reachable`, ...) |
| `--tag T` | Skills: tag or kind; agents: skill; MCP servers: tool name or server name |
| `--severity SEV` | Entries with a linked finding of that severity |
| `--exposed` | Only internet-exposed agents/MCP servers |
| `--limit N` | Maximum results per kind (default 1000) |

`list --out json` emits `{"query": {...}, "agents": [...], "mcp_servers": [...], "skills": [...]}`.

---

## Importers and merge rules

### Format auto-detection

| Artifact | Detection |
|---|---|
| MCPMap inventory | `schema: "mcpmap.inventory/v1"` |
| Agent Identity Graph snapshot | `schema: "agent-identity-graph/v1"` or `agent-identity-graph.snapshot/v1` |
| agent-preflight report | `schema` starting `agent-preflight`, or JSON with `findings` + `target` |
| Catalog file | `schema: "agent-catalog/v1"` |

Unknown formats fail with an explicit error; use `--kind` to force a parser.

### What each importer reads

**MCPMap (`mcpmap.inventory/v1`)**
- MCP assets: URL, host, state, TLS flags → MCP server with `transport` (streamable/sse), `state`, `internet_exposed` (state `reachable`), server name/version/protocol, capabilities, auth (`unauthenticated`, required scheme, or `none`), and tools with description/read-only/destructive hints.
- A2A assets → agent with `kind: a2a`, URL, display name `Name (host)`, internet exposure, description/version/security schemes; each agent-card **skill** becomes a skill entry (`kind: a2a`, tags, examples).
- Candidate assets are imported as not exposed with `state: candidate`.

**Agent Identity Graph snapshot (`agent-identity-graph/v1`)**
- `MCPServer` nodes → MCP servers (URL attribute, provider, environment, owner, internet-exposed, MCPMap server/protocol attributes if present).
- `Agent` nodes → agents (URL from `url`/`mcpmap_url`; AIG nodes imported from MCPMap are classified `kind: a2a`, other agents `kind: manifest`).
- `exposes` edges (MCP server → tool) → merge tool names into the MCP server; `uses` edges (agent ↔ MCP server) → link agent `mcp_servers`.
- The AIG snapshot's findings are not duplicated; source, environment and exposure enrich the catalog entries.

**agent-preflight report**
- `mcp_servers` / `mcpServers` / `servers` (list or map) → MCP servers with command/args (stdio) or URL transport, auth, and agent ownership.
- `skills` / `agent_skills` → skills (`kind: skill` or declared kind) owned by the target agent.
- `findings` → `FindingRef` entries attached to the agent; when `server`/`mcp_server` is present they are attached to the referenced MCP server too (and to all MCP servers referenced by that agent).
- Target basename/Harness → coding agent (`kind: coding-agent`, harness name) linked to its MCP servers and skills.

> agent-preflight output formats vary by subcommand (`check`, `inventory`, `policy`). The importer accepts the JSON report shapes above; other fields are preserved only where mapped. Unsupported shapes still create the agent from `target`/`agent` if present, or return a clean parse error if the file is invalid JSON.

### Identity and merging

Merge keys are deterministic and stable across tools:

| Kind | ID | Rationale |
|---|---|---|
| MCP server with URL | `mcp:<normalized-url>` | Same endpoint seen by MCPMap and AIG lands on one entry |
| Local MCP server (no URL) | `mcp:<harness>/<name>` or `mcp:<name>` | No URL; namespaced by harness when known |
| Agent with URL | `agent:<normalized-url>` | A2A agent from MCPMap and AIG merge by URL |
| Agent without URL | `agent:<name>` (coding/manifest agents) | |
| Skill | `skill:<owner>/<name>` | A2A skill owner is the agent name; preflight skill owner is the target agent |

Merging is deterministic and additive:
- Empty fields are filled; existing non-empty fields are kept.
- `observations` accumulate `{source, ref, url, state, engagement, first_seen, last_seen}` (deduplicated); `first_seen`/`last_seen` take min/max.
- Lists (tools, skills, MCP links, credentials, tags, aliases) are unioned and sorted; findings are unioned by source/rule/id/severity/title.
- Exposure is monotonic: a reachable observation sets `internet_exposed: true`; AIG environment data fills empty environment fields (MCPMap engagement is kept as an attribute, not treated as an environment).
- Tools merge by name; missing descriptions/hints are filled from later observations.

Re-importing identical artifacts yields an **empty diff** and no duplicate entries.

### Dependencies and offline operation

- The catalog builder does **not** call MCPMap, AIG or agent-preflight binaries; it reads their JSON artifacts. This keeps the catalog portable and offline.
- To build the loop: `mcpmap` produces inventories (`--save-inventory`), `aig build --mcpmap inventory.json` produces a cross-linked snapshot, `agent-preflight` produces JSON reports, and `agent-catalog import` merges all three.
- No network access, no execution of paths/commands/URLs from artifacts, and no credentials are used. Catalog entries are metadata, not verification of live state.

---

## Catalog schema (`agent-catalog/v1`)

```json
{
  "schema": "agent-catalog/v1",
  "generated_at": "2026-12-18T00:00:00Z",
  "updated_at": "2026-12-18T00:00:00Z",
  "sources": [{"kind": "mcpmap", "path": "examples/mcpmap-inventory.json", "imported_at": "...", "sha256": "..."}],
  "agents": [
    {
      "id": "agent:https://agent.example.test/.well-known/agent-card.json",
      "name": "release-agent",
      "kind": "a2a",
      "provider": "mcpmap",
      "environment": "prod",
      "url": "https://agent.example.test/.well-known/agent-card.json",
      "internet_exposed": true,
      "source": "mcpmap",
      "mcp_servers": ["mcp:https://mcp.example.test/mcp"],
      "skills": ["skill:release-agent/deploy"],
      "findings": [],
      "first_seen": "2026-12-18T00:00:00Z",
      "last_seen": "2026-12-18T00:00:00Z",
      "observations": [{"source": "mcpmap", "state": "reachable", "...": "..."}]
    }
  ],
  "mcp_servers": [
    {
      "id": "mcp:https://mcp.example.test/mcp",
      "name": "docs (mcp.example.test)",
      "transport": "streamable",
      "url": "https://mcp.example.test/mcp",
      "auth": "unauthenticated",
      "state": "reachable",
      "internet_exposed": true,
      "server_name": "docs",
      "server_version": "1.2.3",
      "protocol_version": "2025-06-18",
      "tools": [{"name": "run_shell", "description": "Execute a shell command", "destructive_hint": true}],
      "findings": [],
      "observations": []
    }
  ],
  "skills": [
    {
      "id": "skill:release-agent/deploy",
      "name": "deploy",
      "description": "Deploy a release",
      "kind": "a2a",
      "owner": "release-agent",
      "agent_id": "agent:https://agent.example.test/.well-known/agent-card.json",
      "agent_name": "release-agent",
      "tags": ["release"],
      "observations": []
    }
  ]
}
```

Catalog files are strict JSON (unknown top-level fields rejected on load), written atomically (temp file + rename), and sorted deterministically by ID.

## Limits and roadmap

**Known limits (alpha):**
- JSON catalog store only (no SQLite server/UI/API yet); catalogs are designed to be committed or stored as artifacts and merged via `diff`.
- Importers support the documented artifact shapes; agent-preflight subcommand report formats vary, so only the mapped fields are captured and unmapped fields are not preserved.
- No live collection: MCPMap, AIG and agent-preflight must run first and produce JSON. No network calls.
- URL-based identity is exact after trimming trailing `/` and lowercasing; URLs with differing schemes/hosts/paths are separate entries. Non-URL agents merge by name only.
- Observations retain first/last seen from artifact timestamps; the catalog does not track deletion history beyond what `diff` reports.
- Skills are a flat catalog of A2A agent-card skills and preflight skill declarations; there is no schema validation of skill capability contracts yet.

**Roadmap:**
- SQLite backend and `agent-catalog serve` read-only HTTP UI/API.
- Optional import from MCPMap A2A/agent JSON reports, AIG CSV/Neo4j exports and AgentIR manifests.
- Scheduled `diff` alerting, ownership annotations and expiring attestations.
- Signature verification of source artifacts and signed catalog exports.
- Richer skill schema (inputs/outputs, risk hints) and cross-catalog federation.

See [CHANGELOG.md](CHANGELOG.md).

---

## Development

```sh
go test ./...
go vet ./...
go run ./cmd/agent-catalog doctor
```

Repo layout:

```text
cmd/agent-catalog/            # CLI (import, list, show, stats, export, diff, doctor, version)
internal/catalog/             # model, deterministic store, importers, query, diff, renderers
internal/selftest/            # offline doctor fixtures
examples/                     # synthetic MCPMap inventory, AIG snapshot and agent-preflight report
scripts/build-release.sh      # cross-platform release archive builder
```

Tests use temporary directories and synthetic fixtures only; no network calls or real data. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

---

## Agent Security Stack

Agent Catalog is the **inventory/catalog** layer that connects the artifacts of the other tools:

| Layer | Project | Purpose |
|---|---|---|
| Prevent | [preflight](https://github.com/Amirhosseing/preflight) | Runtime-aware configuration preflight for self-hosted security stacks |
| Prevent | [agent-preflight](https://github.com/Amirhosseing/agent-preflight) | Offline, zero-execution preflight for AI coding agents and MCP configuration |
| Prevent (CI→cloud) | [trustgate](https://github.com/Amirhosseing/trustgate) | Offline CI-to-cloud OIDC identity trust auditor for GitHub Actions + AWS IAM |
| Detect | [preflight-detect](https://github.com/Amirhosseing/preflight-detect) | Testable detections, fixture replay and SIEM conversion for agent/MCP telemetry |
| Map identity | [agent-identity-graph](https://github.com/Amirhosseing/agent-identity-graph) | Blast-radius paths from agents to credentials, roles and resources |
| Respond | [agentir](https://github.com/Amirhosseing/agentir) | Offline DFIR, evidence vault and timeline reconstruction for coding agents |
| External ASM | [mcpmap](https://github.com/Amirhosseing/mcpmap) | Authorized, passive-first discovery of external MCP, A2A and OAuth endpoints |
| **Catalog** | **[agent-catalog](https://github.com/Amirhosseing/agent-catalog)** | **Persistent merged registry of agents, MCP servers and skills across artifacts** |

Portfolio hub: [@Amirhosseing](https://github.com/Amirhosseing)

## License

Apache-2.0. See [LICENSE](LICENSE).
