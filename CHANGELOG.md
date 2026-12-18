# Changelog

All notable changes to Agent Catalog are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned

- SQLite backend and read-only `serve` HTTP UI/API.
- Additional importers (MCPMap A2A reports, AIG CSV/Neo4j exports, AgentIR manifests, CycloneDX AI-BOM).
- Source artifact signature verification and signed catalog exports.
- Scheduled diff alerts, ownership annotations and expiring attestations.
- Richer skill schema (inputs/outputs, risk hints) and cross-catalog federation.

## [0.1.0] - 2026-12-18

### Added

- Offline Go CLI `agent-catalog` with `import`, `list`, `show`, `stats`, `export`, `diff`, `doctor` and `version`; zero third-party dependencies.
- Persistent catalog model (`agent-catalog/v1`) with three entity kinds:
  - **MCP servers**: transport, URL, command/args, auth, state, exposure, server name/version/protocol, tools, findings, observations.
  - **Agents**: kind (A2A, manifest, coding-agent), provider, harness, owner, environment, URL, exposure, linked MCP servers, skills, credentials, findings, observations.
  - **Skills**: name, description, kind, owner, owning agent, tags, examples, observations.
- Strict JSON storage: unknown fields rejected, deterministic sorted output, atomic save (temp + rename), duplicate-ID validation.
- **MCPMap inventory importer** (`mcpmap.inventory/v1`): external MCP endpoints and tools/hints/auth/state/TLS attributes; A2A agents with agent-card skills; candidate vs reachable exposure.
- **Agent Identity Graph snapshot importer** (`agent-identity-graph/v1`): `MCPServer`/`Agent` nodes enriched with URL, provider, environment, owner and exposure; `exposes` edges add tools; `uses` edges link agents to MCP servers.
- **agent-preflight report importer**: coding-agent target and harness, local MCP servers (stdio command/args or URL), skill declarations and findings attached to the agent and referenced MCP servers.
- Deterministic identity and merge rules: URL-based IDs for external MCP servers/agents so MCPMap and AIG entries merge, local MCP by name/harness, skills by owner+name; additive field filling, unioned lists/tools/findings, accumulated observations with first/last seen timestamps, monotonic exposure.
- Format auto-detection from JSON content (`--kind` override) and source digest recording (`sources[]`).
- Query engine (`list`) with `--kind`, `--text`, `--source`, `--owner`, `--environment`, `--state`, `--tag`, `--severity`, `--exposed`, `--limit` and `text`/`json`/`markdown` output; `show <id>` full JSON entry.
- Exports: JSON, text, Markdown and CSV; `stats` text/JSON.
- Catalog diff (`diff`) by entity ID ignoring observation/time metadata, with text/JSON/Markdown output and exit code `2` when catalogs differ.
- `doctor` offline self-test: imports synthetic MCPMap inventory, AIG snapshot and agent-preflight report, verifies counts (2 agents, 2 MCP servers, 2 skills, 2 findings, 2 exposed), cross-linking/merging, search filters, deterministic output and idempotent re-import (empty diff).
- Examples (`examples/mcpmap-inventory.json`, `examples/aig-snapshot.json`, `examples/agent-preflight-report.json`), unit and CLI tests, CI matrix (ubuntu/windows/macos) + offline demo asserting import/query/export/diff, release workflow with cross-platform archives and `checksums.txt`.
- Docs: README (commands, importer/merge rules, schema, limits), CONTRIBUTING, SECURITY, CHANGELOG and license.

### Known limitations

- JSON catalog store only; no SQLite/server/UI/API yet.
- Importers cover documented artifact shapes; unknown agent-preflight subcommand formats may only capture target/harness or fail cleanly.
- No live collection; artifacts must be produced by sibling tools first.
- URL identity is normalized only for case and trailing slashes.

[Unreleased]: https://github.com/Amirhosseing/agent-catalog/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Amirhosseing/agent-catalog/releases/tag/v0.1.0
