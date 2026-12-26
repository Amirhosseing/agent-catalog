# Changelog

All notable changes to Agent Catalog are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **Packaging manifests** for the current release (`0.2.1`) are now maintained in-repo: Homebrew formula `Formula/agent-catalog.rb` (class `AgentCatalog`, tap `Amirhosseing/agent-catalog`, macOS/Linux amd64+arm64 tarballs), Scoop manifest `bucket/agent-catalog.json` (Windows x64 zip with `extract_dir`), and winget singleton manifest `packaging/winget/Amirhosseing.AgentCatalog.yaml` (v1.6.0, `Amirhosseing.AgentCatalog`, zip with portable nested installer); all URLs/SHA-256 values come from the published v0.2.1 `checksums.txt`.
- `scripts/update_packaging.py --version X.Y.Z --checksums PATH [--repo DIR]` deterministically (and idempotently) rewrites version, URLs and hashes in the three manifests; the release workflow runs it after publishing a release and commits any changes to `main` as `github-actions[bot]` (fetch/rebase/push). Winget submission to `microsoft/winget-pkgs` remains a manual maintainer step.
- README installation section documents `brew tap`/`brew install`, `scoop bucket add`/`scoop install`, `go install ...@latest`, the manifest locations, and the manual winget submission.

### Planned

- Additional importers (MCPMap A2A reports, AIG CSV/Neo4j exports, CycloneDX AI-BOM).
- Scheduled diff/expiry alerting and webhook/CI integrations.
- Key rotation/revocation guidance, signed attestations and multi-signature policies.
- Richer skill schema (inputs/outputs, risk hints) and cross-catalog federation.
- Server ergonomics: optional live reload and TLS termination guidance.

## [0.2.1] - 2026-12-26

### Added

- **Release supply chain**:
  - `scripts/make-sbom.py` (stdlib only) generates a deterministic CycloneDX 1.5 SBOM for every release archive (`dist/<archive>.cdx.json`, e.g. `agent-catalog_0.2.1_linux_amd64.cdx.json`) with per-file SHA-256, size, archive and path properties, and rewrites `checksums.txt` to cover archives and SBOMs.
  - Keyless cosign signing of every archive, SBOM and `checksums.txt` (`<artifact>.sigstore.json` bundles) plus GitHub build-provenance attestations (`actions/attest-build-provenance`, keyless OIDC) covering archives, SBOMs and checksums.
  - The release workflow verifies provenance (`gh attestation verify`) and cosign signatures (`cosign verify-blob` with the release workflow identity and GitHub OIDC issuer) for every artifact before publishing; README documents the verification commands.
- **Published JSON Schema** for `agent-catalog/v1` at `schemas/agent-catalog.v1.schema.json` (JSON Schema draft 2020-12; `$id` under `schemas/`), with `schemas/README.md` (compatibility policy: additive fields, consumers ignore unknown properties) and a deterministic fixture `schemas/testdata/catalog.json` generated from the offline examples.
  - `internal/schemacheck`, a stdlib-only schema validator and tests run by `go test ./...`: validates the committed fixture, a freshly built catalog from `examples/`, and rejects malformed documents (schema id, required fields, unknown properties, enums/patterns/types).
- **CodeQL and OpenSSF Scorecard workflows** (`.github/workflows/codeql.yml`, `.github/workflows/scorecard.yml`), all actions pinned to verified commit SHAs; Scorecard results are published and uploaded as SARIF.
- **CI reliability**: the macOS matrix job now uses `macos-15-intel` (one macOS job, `fail-fast: false`), workflow-level concurrency cancels superseded runs (`ci-${{ github.ref }}`), and every job has a `timeout-minutes` (20; 30 for the demo job).
- README/SECURITY/CONTRIBUTING documentation for release verification, the published schema and the SBOM/signing scripts.

### Fixed

- AIG snapshot import no longer panics or mis-attributes edges that reference missing nodes: `importAIG` previously looked up `nodeByID[e.From]`/`nodeByID[e.To]` without the comma-ok form, so a missing endpoint resolved to node index 0 (an edge with no nodes panicked with `index out of range`, and a dangling `exposes` edge whose node 0 was an `MCPServer` dereferenced a nil `*MergeStats`). Edges with absent endpoints are now skipped and `MergeStats` pointers are guarded; regression test in `internal/catalog/aig_edges_test.go`.
- `TestServeCLIEndToEnd` no longer flakes on slow Windows runners: idle HTTP connections are closed before shutdown and the wait for the serve command to exit has headroom over the 5s graceful-shutdown timeout.

### Changed

- Version bumped to `0.2.1` (CLI default, `scripts/build-release.sh` default).
- Release workflow now attests and signs releases as described above; build-provenance attestation is active for releases tagged v0.2.1 and later. Verify a downloaded archive with `gh attestation verify <archive> --repo Amirhosseing/agent-catalog` and `cosign verify-blob` (see README "Verifying releases").
- `scripts/build-release.sh` removes stale `*.cdx.json` and `*.sigstore.json` bundles before rebuilding so local rebuilds stay clean.
- README, SECURITY.md and CONTRIBUTING.md document release SBOMs/signatures/attestations, the published schema and that `go test ./...` includes schema validation.

## [0.2.0] - 2026-12-22

### Added

- **Read-only catalog server** (`agent-catalog serve --catalog FILE [--listen 127.0.0.1:8090] [--token-file FILE]`):
  - JSON endpoints `/healthz`, `/api/stats`, `/api/entries` (filters `kind`, `text`/`q`, `source`, `owner`, `environment`, `state`, `tag`, `severity`, `exposed`, `expired`, `expiring_before`, `limit`, `now`) and `/api/entries/<id>`; `400` on malformed parameters, `404` on unknown entries.
  - One embedded offline HTML page (`/`) listing and filtering entries with a server-side GET form; no CDN, no scripts, no images, `html/template` escaping, strict CSP and security headers.
  - Loopback listener by default; non-loopback addresses (including `0.0.0.0`/empty host) are refused without a bearer token from `--token-file` or `AGENT_CATALOG_TOKEN`; constant-time bearer check on every route when configured.
  - Read-only (`GET`/`HEAD` only, `405` otherwise), immutable in-memory snapshot, conservative HTTP timeouts, graceful `SIGINT`/`SIGTERM` shutdown. Tests use `httptest` plus one loopback listener test.
- **Ed25519 signing and verification** (`internal/sign`):
  - `keygen` (PKCS#8 private / PKIX public PEM, refuses overwrite), `sign` (detached `<file>.sig`, schema `agent-catalog.signature/v1`, hex `key_id`, `signed_at`, `file`, `sha256`, base64 signature over raw bytes), `verify` (`--public-key`, `--sig`, `--json`).
  - `export --sign-key FILE [--signed-at RFC3339]` writes `<output>.sig` for the exported JSON/text/Markdown/CSV (requires `--output FILE`).
  - `import --verify-key FILE [--require-signature]` verifies each artifact's `<artifact>.sig` before importing anything; missing sidecars warn unless `--require-signature` is set; failures leave the catalog untouched.
  - `verify`/`import` also verify sibling source artifact signatures with the same pinned key: `mcpmap.signature/v1`, `agentir.signature/v1`, `agent-identity-graph.signature/v1` (digest-signed, `ed25519:` key ID) and `aig.file-signature/v1`.
- **Ownership annotations and expiring attestations**:
  - Additive `attestation` object (`owner`, `expires` YYYY-MM-DD UTC, `note`, `updated_at`) on agents, MCP servers and skills; `agent-catalog/v1` remains backward compatible.
  - `annotate --catalog FILE <id...> [--owner NAME] [--expires YYYY-MM-DD] [--note TEXT] [--clear] [--clear-expiry] [--now RFC3339]`: atomic multi-ID annotation, sets entry `owner`, survives re-imports, validates dates and rejects conflicting flags.
  - `list --expired`, `--expiring-before YYYY-MM-DD`, `--now RFC3339`; `--owner` also matches attestation owner. Expiry is inclusive through the UTC expiry date.
  - `stats` adds `attested`/`expired` counts; text output shows `owner=`, `expires=` and `EXPIRED`; `diff`/`show`/JSON export include annotations.
- **AgentIR case manifest importer** (`agentir.case/v1`): auto-detected; creates one coding-agent entry per harness (`agent:agentir/<harness>`) with artifact counts, categories, tool/created-at attributes and observations from manifest metadata only. Evidence files are never opened. Validates schema, non-empty `files`, unique non-empty file IDs.
- **Doctor self-test** extended with Ed25519 sign/verify/tamper checks, annotation/expiry filter checks, AgentIR import and an in-memory HTTP handler check (22 assertions).
- **Tests**: unit tests for `internal/sign`, `internal/server` (httptest), annotations/expiry/AgentIR in `internal/catalog`, and CLI tests for `annotate`, `serve` (validation + end-to-end loopback with and without token), `keygen`/`sign`/`verify`, signed exports and signed source imports.
- **Docs/CI**: README sections for the server, signing, annotations and AgentIR importer with updated limits/roadmap; CHANGELOG, CONTRIBUTING, SECURITY updated; `examples/agentir-manifest.json`; CI demo exercises annotate, signed exports, verified imports, AgentIR and the live read-only server; workflow actions pinned to commit SHAs.

### Changed

- Version bumped to `0.2.0` (CLI, release script default).
- Unknown import kind errors now list `agentir`; CSV export header and existing commands/flags/exit codes are unchanged.
- Staticcheck v0.8.2 findings in existing code fixed (unused helpers, loop simplifications).

### Known limitations

- JSON catalog store only (deliberate zero-dependency choice; no SQLite driver).
- Server serves an in-memory snapshot (no live reload), has no built-in TLS or write API, and supports a single optional bearer token.
- No key rotation/revocation, transparency log or signed attestations; agent-preflight artifacts have no native signature format.
- AgentIR import is manifest-level only (harness coding agents, counts/categories), not per-session or findings.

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

[Unreleased]: https://github.com/Amirhosseing/agent-catalog/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/Amirhosseing/agent-catalog/releases/tag/v0.2.1
[0.2.0]: https://github.com/Amirhosseing/agent-catalog/releases/tag/v0.2.0
[0.1.0]: https://github.com/Amirhosseing/agent-catalog/releases/tag/v0.1.0
