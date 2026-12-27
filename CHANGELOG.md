# Changelog

All notable changes to Agent Catalog are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Repository CODEOWNERS, issue/PR templates, CITATION.cff and comparison/benchmark documentation.

## [0.3.0] - 2026-12-27

### Added

- **CycloneDX AI-BOM importer** (`bomFormat: "CycloneDX"`, specVersion 1.5 or 1.6; auto-detected and also selectable with `--kind cyclonedx`):
  - Deterministic documented mapping: `application`/`service`/`platform` components with MCP markers (`cdx:ai:mcp`/`agentsec:mcp`, protocol `mcp`, or `mcp` in name/`bom-ref`/description) → MCP servers; other `application`/`service`/`platform` components and components with `cdx:ai:agent`/`agentsec:agent` → agents (agent `kind` = component type); `library`/`framework`/`machine-learning-model`/`data`/other types → skills with kinds `library`/`framework`/`model`/`dataset`/`skill`.
  - Owner from `agentsec:owner`/`cdx:ai:owner`, else supplier/publisher/author/group; provider from publisher/supplier; endpoint URL from `cdx:ai:endpoint`/`cdx:ai:url`/`agentsec:*`/`url`/`endpoint` or the first `externalReferences[].url`; `agentsec:expires`/`cdx:ai:expires` (YYYY-MM-DD) becomes the attestation expiry.
  - Provenance in `attributes`: `cdx_type`, `cdx_bom_ref`, `cdx_version`, `cdx_group`, `cdx_purl`, `cdx_supplier`, `cdx_publisher`, `cdx_author`, `cdx_license`, `cdx_parent_ref`, `cdx_root_component`, `cdx_spec_version`, `cdx_serial_number`, `cdx_hashes`, `cdx_sha256`, `cdx_properties` (all `cdx:ai:*`/`agentsec:*` properties verbatim), `cdx_external_references`, `description`; observation `{source: "cyclonedx", ref: <serialNumber|basename>}`.
  - Whole-BOM validation before merging (bomFormat, specVersion, `metadata.component`, every component recursively needs a name or `bom-ref`) so malformed BOMs never leave a partial catalog. Nested `components[]` are imported recursively. Re-import is idempotent with an empty `diff`; entries merge with existing MCPMap/AIG entries by URL identity.
  - Synthetic fixture `examples/ai-bom.cdx.json` (CycloneDX 1.6, 7 components + 1 nested library).
- **Expiry alerting and CI gate**:
  - `agent-catalog check --catalog FILE [--expiring-within DAYS] [--fail-on-expired] [--now RFC3339] [--out text|json]`: deterministic expiry report (expired / expiring / valid counts, per-entry `days_left`, sorted by `(expires, kind, id)`); exit `2` when expired entries exist and `--fail-on-expired` is set, `1` on usage/IO errors, `0` otherwise. Expiry stays inclusive through the UTC expiry date.
  - `agent-catalog notify --catalog FILE --webhook-url URL [--expiring-before DAYS] [--token-file FILE] [--dry-run] [--fail-on-expired] [--stats=false] [--now RFC3339] [--timeout DURATION] [--attempts N]`: POSTs a JSON payload (`schema: "agent-catalog.expiry-notification/v1"`, `tool`, `tool_version`, `generated_at`, `today`, `expiring_before`, `status`, `expired_count`, `expiring_count`, `expired[]`, `expiring[]`, full `stats` summary (omitted with `--stats=false`) and `summary`) to a generic webhook. `--expiring-before` is a day window (default 7). Bounded retries (default 3 attempts; network errors, 408, 429, 5xx; exponential backoff), per-attempt timeout (default 10s), redirects never followed, bearer token from `--token-file` never logged and redacted from errors, URL credentials/query stripped from output. `--dry-run` prints the payload without sending; `--fail-on-expired` delivers first and then exits `2` when expired entries exist.
  - `internal/notify` package (payload builder + HTTP client) with `httptest` unit tests (success, bearer header, retry on 503/429, exhausted retries, no retry on non-transient 4xx, timeout, redirect refusal, token redaction, token-file validation) and CLI tests (payload shape, dry-run, fail-on-expired, retries, error paths).
  - Example workflow `.github/workflows/catalog-expiry.yml` (weekly cron + `workflow_dispatch` inputs `expiring_within`/`fail_on_expired`; builds the binary, runs `check --fail-on-expired`, optionally calls `notify` when secrets `CATALOG_WEBHOOK_URL`/`CATALOG_WEBHOOK_TOKEN` are set, uploads text/JSON reports; actions pinned to commit SHAs; never pushes).
- **Multi-signature policies and key rotation**:
  - `sign --key A --key B [--key C ...]` writes a multi-signature bundle `<file>.sig.json` (`agent-catalog.signatures/v1`: `{schema, algorithm, file, sha256, signatures[]}` with `{key_id, signed_at, file, sha256, signature}` per key, sorted by `key_id`, atomic write). A single `--key` still writes the classic `<file>.sig` sidecar (unchanged, backward compatible).
  - `verify --public-key A [--public-key B ...] [--threshold N]` (default threshold = all distinct supplied keys) verifies M-of-N policies against bundles, failing closed on insufficient valid signatures, duplicate bundle keys, wrong keys, tampered files/signatures, unknown schema/algorithm or strict-parse errors. When `--sig` is omitted, `<file>.sig.json` is preferred over `<file>.sig`; a single-signature `.sig` sidecar can only satisfy a threshold of 1. `--json` emits `{schema, file, sha256, algorithm, signed_at, key_id, threshold, required, keys_supplied, verified_key_ids, signatures}`. Sibling source artifact single-signature schemas remain supported.
  - `import --verify-key` is repeatable and accepts `--threshold N`; bundle sidecars are verified with the threshold, single sidecars require threshold 1, missing sidecars warn unless `--require-signature`, and any failure leaves the catalog untouched.
  - `rotate --old-key OLD.pem --new-key NEW.pem [--now RFC3339] <file...>` verifies each file's existing sidecar (bundle or single `.sig`) with the old key, then writes a new bundle containing the new signature plus other signers' carried-over signatures and removes the old single `.sig`. Multi-file rotation is all-or-nothing; wrong old key, same key, tampered file or missing sidecar is refused without writing anything.
- **Cross-catalog federation**:
  - `agent-catalog merge --catalog FILE --source OTHER.json [--source OTHER2.json ...] [--label NAME] [--now RFC3339]` (alias `federate`; positional source paths also accepted) merges `agent-catalog/v1` catalogs by existing entry IDs with the additive merge rules. Every federated entry gains an observation `{source: "federated", ref: label}` and `attributes.federated_from` labels; attestations are carried over when the target entry has none; sources are recorded as `{kind: "federated", path, label, imported_at, sha256}`. `--label` defaults to the source's inherited single federation label or the file basename. Deterministic, idempotent (re-merge yields an empty diff).
  - `import` auto-detects `agent-catalog/v1` files and federates them (with optional `--label`, or `--kind catalog`), while still importing source artifacts on the same command line.
- **Schema (`agent-catalog/v1`, additive only)**: `sources[].kind` accepts `cyclonedx` and `federated`; `sources[]` gains optional `label`; observation `source` accepts `cyclonedx` and `federated`; entry `source` accepts `cyclonedx`; skill `kind` accepts `model`, `dataset`, `library`, `framework`; agent `kind` is a free-form string (CycloneDX component types). `schemas/testdata/catalog.json` regenerated from all five example artifacts (including `examples/ai-bom.cdx.json`); `internal/schemacheck` validates the fresh catalog with CycloneDX entries and a federated catalog, plus new negative cases.
- **Doctor**: 6 new assertions (28 total): CycloneDX AI-BOM import, expiry report classification, 2-of-3 threshold verification (pass at 2, fail at 3), key rotation, catalog federation, and webhook notify retry/payload against an in-memory `httptest` server.
- **CI demo**: exercises AI-BOM import/idempotent re-import, `check`/`notify --dry-run` exit codes and payload, 2-of-3 bundle verification and failure at threshold 3, rotation, and `merge`/`import` federation, with Python assertions and artifact uploads.
- **Tests**: `internal/catalog/trackc_test.go` (CycloneDX detection/mapping/merge/errors/example fixture, expiry report, federation), `internal/sign/bundle_test.go` + `rotate_test.go` (2-of-2, 2-of-3, 3-of-3 failure, wrong keys, tampering, malformed bundles, rotation with carry-over and atomic multi-file), `internal/notify/notify_test.go`, and `cmd/agent-catalog/v03_test.go` (CLI end-to-end for all Track C commands).

### Changed

- **Packaging manifests** are maintained in-repo: Homebrew formula `Formula/agent-catalog.rb` (class `AgentCatalog`, tap `Amirhosseing/agent-catalog`, macOS/Linux amd64+arm64 tarballs), Scoop manifest `bucket/agent-catalog.json` (Windows x64 zip with `extract_dir`), and winget singleton manifest `packaging/winget/Amirhosseing.AgentCatalog.yaml` (v1.6.0, `Amirhosseing.AgentCatalog`, zip with portable nested installer); the release workflow refreshes URLs/SHA-256 from the published `checksums.txt` via `scripts/update_packaging.py --version X.Y.Z --checksums PATH [--repo DIR]` and commits any changes to `main` as `github-actions[bot]`. Winget submission to `microsoft/winget-pkgs` remains a manual maintainer step.
- README installation section documents `brew tap`/`brew install`, `scoop bucket add`/`scoop install`, `go install ...@latest`, the manifest locations, and the manual winget submission.
- Version bumped to `0.3.0` (`internal/version`, `scripts/build-release.sh` default).
- README, SECURITY, CONTRIBUTING and `schemas/README.md` document the new importers, commands, formats, exit codes, network behaviour, threat-model additions and additive schema changes; limits/roadmap updated (multi-signature/rotation now built in; webhook payloads unsigned, no durable outbox, CycloneDX JSON-only heuristics).
- Merge rules: `MergeAgent`/`MergeMCPServer`/`MergeSkill` now also adopt a source attestation when the target entry has none, and union `attributes.federated_from`; all other attribute conflicts still keep the existing value.

### Fixed

- CycloneDX components that are malformed (missing name and `bom-ref`) are rejected before any entry is merged instead of leaving a partially imported BOM.

### Planned

- Additional importers (MCPMap A2A reports, AIG CSV/Neo4j exports, CycloneDX XML).
- Signed webhook payloads and a durable notification queue.
- Key revocation metadata and signed attestations.
- Richer skill schema (inputs/outputs, risk hints) and remote catalog federation.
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
