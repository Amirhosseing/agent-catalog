# Agent Catalog

**One offline, persistent registry for agents, MCP servers and skills — fed by MCPMap, Agent Identity Graph, agent-preflight and AgentIR.**

[![CI](https://github.com/Amirhosseing/agent-catalog/actions/workflows/ci.yml/badge.svg)](https://github.com/Amirhosseing/agent-catalog/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Amirhosseing/agent-catalog)](https://github.com/Amirhosseing/agent-catalog/releases)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Amirhosseing/agent-catalog/badge)](https://scorecard.dev/viewer/?uri=github.com/Amirhosseing/agent-catalog)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go 1.27.5+](https://img.shields.io/badge/Go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Status: alpha](https://img.shields.io/badge/status-alpha-orange.svg)](#limits-and-roadmap)

The other tools in the Agent Security Stack produce **per-scan** facts: an MCPMap inventory, an AIG snapshot, an agent-preflight report, an AgentIR case manifest. Agent Catalog turns those into a **merged, queryable, versionable catalog** of:

- **MCP servers** — external endpoints discovered by MCPMap, internal graph nodes from AIG, local MCP configs from agent-preflight; with transport, auth, state, server version, tools, exposure and linked findings.
- **Agents** — external A2A agents from MCPMap, graph agents from AIG, coding-agent targets from agent-preflight, and harnesses observed in AgentIR case manifests; with harness, owner, environment, linked MCP servers, skills and findings.
- **Skills** — A2A agent-card skills (name, description, tags, examples) from MCPMap and skill declarations from agent-preflight reports.

No cloud credentials and no execution of imported content. Imports, queries, federation and signing never touch the network; the only network-capable commands are the explicitly started read-only `serve` listener and the explicit `notify --webhook-url` expiry webhook POST. Catalog JSON is deterministic and diffs cleanly, can be annotated with owners/attestation expiries, gated in CI (`check`), alerted on (`notify`), federated across teams (`merge`) and signed with Ed25519 (single signatures, M-of-N bundles and key rotation).

**Evidence:** [comparison and scope](docs/comparison.md) · [benchmark method](docs/benchmark.md).

---

## Installation

```sh
# Homebrew (macOS and Linux; this repository doubles as a tap)
brew tap Amirhosseing/agent-catalog https://github.com/Amirhosseing/agent-catalog
brew install agent-catalog
```

```powershell
# Scoop (Windows)
scoop bucket add agent-catalog https://github.com/Amirhosseing/agent-catalog
scoop install agent-catalog
```

```sh
# Go toolchain (Go 1.27.5+, zero third-party dependencies)
go install github.com/Amirhosseing/agent-catalog/cmd/agent-catalog@latest
```

Prebuilt archives for Linux, macOS and Windows are attached to every [release](https://github.com/Amirhosseing/agent-catalog/releases); see [Verifying releases](#verifying-releases) for checksums, SBOMs, provenance and cosign signatures.

The Homebrew formula lives at [`Formula/agent-catalog.rb`](Formula/agent-catalog.rb), the Scoop manifest at [`bucket/agent-catalog.json`](bucket/agent-catalog.json), and the winget singleton manifest at [`packaging/winget/Amirhosseing.AgentCatalog.yaml`](packaging/winget/Amirhosseing.AgentCatalog.yaml) (`Amirhosseing.AgentCatalog`, x64 zip with a portable nested installer for `agent-catalog.exe`). `scripts/update_packaging.py` refreshes all three from the release `checksums.txt`; the release workflow commits that update to `main` after publishing. **Winget submission is manual**: the manifest is kept current here, but publishing it to the community `microsoft/winget-pkgs` catalog requires a maintainer to run `wingetcreate submit packaging/winget/Amirhosseing.AgentCatalog.yaml` (or open a manifest PR), so `winget install Amirhosseing.AgentCatalog` becomes available only after that submission.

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

# Ownership annotations and expiring attestations
./bin/agent-catalog annotate --catalog catalog.json 'mcp:https://mcp.example.test/mcp' \
  --owner platform-sec --expires 2026-12-31 --note "annual review" --now 2026-12-22T00:00:00Z
./bin/agent-catalog list --catalog catalog.json --owner platform-sec
./bin/agent-catalog list --catalog catalog.json --expired --now 2027-01-01T00:00:00Z
./bin/agent-catalog list --catalog catalog.json --expiring-before 2026-12-31 --now 2026-12-22T00:00:00Z

# Ed25519 keys, detached signatures and signed exports
./bin/agent-catalog keygen --private agent-catalog-private.pem --public agent-catalog-public.pem
./bin/agent-catalog export --catalog catalog.json --out json --output catalog-export.json \
  --sign-key agent-catalog-private.pem --signed-at 2026-12-22T00:00:00Z
./bin/agent-catalog verify --public-key agent-catalog-public.pem catalog-export.json
./bin/agent-catalog import --catalog catalog.json --verify-key agent-catalog-public.pem \
  --require-signature signed-mcpmap-inventory.json

# AgentIR case manifests and CycloneDX AI-BOMs (auto-detected)
./bin/agent-catalog import --catalog catalog.json examples/agentir-manifest.json
./bin/agent-catalog import --catalog catalog.json examples/ai-bom.cdx.json

# Expiry gate (CI) and webhook notification (prints the payload with --dry-run)
./bin/agent-catalog check --catalog catalog.json --expiring-within 14 --now 2026-12-22T00:00:00Z --fail-on-expired
./bin/agent-catalog notify --catalog catalog.json --webhook-url https://hooks.example.test/notify \
  --expiring-before 14 --now 2026-12-22T00:00:00Z --dry-run

# Multi-signature bundles (M-of-N) and key rotation
./bin/agent-catalog sign --key agent-catalog-private.pem --key second-private.pem catalog-export.json
./bin/agent-catalog verify --public-key agent-catalog-public.pem --public-key second-public.pem \
  --public-key third-public.pem --threshold 2 catalog-export.json
./bin/agent-catalog rotate --old-key agent-catalog-private.pem --new-key replacement-private.pem catalog-export.json

# Cross-catalog federation (merge, or import a catalog directly)
./bin/agent-catalog merge --catalog federated.json --source team-a.json --source team-b.json --label team-a
./bin/agent-catalog import --catalog federated.json --label team-b team-b.json

# Read-only local catalog server (HTML page + JSON API)
./bin/agent-catalog serve --catalog catalog.json --listen 127.0.0.1:8090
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

## Verifying releases

Every release from **v0.2.1** onward ships, for each of the five platform archives
(`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`):

- the archive (`agent-catalog_<version>_<os>_<arch>.tar.gz` or `.zip`),
- a CycloneDX 1.5 SBOM listing every file in the archive with its SHA-256 and size
  (`<archive basename>.cdx.json`, for example `agent-catalog_0.2.1_linux_amd64.cdx.json`),
- a keyless Sigstore cosign bundle (`<archive>.sigstore.json`),
- `checksums.txt` covering all archives and SBOMs (plus `checksums.txt.sigstore.json`).

All of them carry GitHub build-provenance attestations and keyless cosign signatures made by the
release workflow. Download the release assets into one directory, then verify:

```sh
# 1. Checksums (covers archives and *.cdx.json SBOMs)
sha256sum -c checksums.txt --ignore-missing

# 2. Build provenance (downloads the attestation from GitHub; needs the gh CLI)
gh attestation verify <archive> --repo Amirhosseing/agent-catalog

# 3. Cosign keyless signature (replace <tag> with the release tag, e.g. v0.2.1)
cosign verify-blob --bundle <archive>.sigstore.json \
  --certificate-identity "https://github.com/Amirhosseing/agent-catalog/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <archive>
```

The same checks are applied to every `*.cdx.json`, to `checksums.txt` and to the other archives.
The release workflow runs `gh attestation verify` and `cosign verify-blob` for every artifact
before anything is published, so a failed check blocks the release.

Supply-chain checks run in CI: **CodeQL** (Go static analysis, `.github/workflows/codeql.yml`) on
pushes, pull requests and a weekly schedule, and **OpenSSF Scorecard**
(`.github/workflows/scorecard.yml`), whose results are published to the Scorecard API and the
GitHub code-scanning dashboard.

---

## Commands

| Command | Purpose |
|---|---|
| `agent-catalog import --catalog FILE [--kind auto\|mcpmap\|aig\|agent-preflight\|agentir\|cyclonedx\|catalog] [--verify-key FILE ...] [--threshold N] [--require-signature] [--label NAME] [--now RFC3339] <file...>` | Import one or more artifacts into the catalog (created if missing); prints added/updated counts per file; optionally verifies signatures with an M-of-N threshold first; `agent-catalog/v1` files are federated with `--label` |
| `agent-catalog list --catalog FILE [filters] [--out text\|json\|markdown] [--output FILE] [--limit N]` | Query agents, MCP servers and skills |
| `agent-catalog show --catalog FILE <id>` | Show one full catalog entry as JSON (agent, MCP server or skill), including `attestation` when annotated |
| `agent-catalog stats --catalog FILE [--json]` | Summary counts (`--json` emits `{agents, mcp_servers, skills}` shape under `summary` plus source and attestation counts) |
| `agent-catalog export --catalog FILE [--out json\|text\|markdown\|csv] [--output FILE] [--sign-key FILE] [--signed-at RFC3339]` | Export the catalog; `--sign-key` writes a detached `<output>.sig` |
| `agent-catalog diff <old> <new> [--out text\|json\|markdown]` | Compare two catalog versions; exit `2` when they differ |
| `agent-catalog annotate --catalog FILE <id...> [--owner NAME] [--expires YYYY-MM-DD] [--note TEXT] [--clear] [--clear-expiry] [--now RFC3339]` | Set owner and expiring attestation metadata on one or more entries |
| `agent-catalog check --catalog FILE [--expiring-within DAYS] [--fail-on-expired] [--now RFC3339] [--out text\|json]` | CI expiry gate: report expired and soon-expiring attestations; exit `2` on expired when `--fail-on-expired` is set (`1` on errors) |
| `agent-catalog notify --catalog FILE --webhook-url URL [--expiring-before DAYS] [--token-file FILE] [--dry-run] [--fail-on-expired] [--stats=false] [--now RFC3339] [--timeout DURATION] [--attempts N]` | POST a JSON expiry summary (plus full `stats` by default) to a generic webhook with bounded retries; `--dry-run` prints the payload; exit `2` after delivery when `--fail-on-expired` and expired entries exist |
| `agent-catalog merge --catalog FILE [--source OTHER.json ...] [--label NAME] [--now RFC3339]` (alias `federate`) | Merge one or more other `agent-catalog/v1` catalogs into `FILE` (created if missing); records `federated` provenance and `federated_from` labels |
| `agent-catalog serve --catalog FILE [--listen 127.0.0.1:8090] [--token-file FILE]` | Run the read-only HTTP API + embedded offline HTML page (loopback by default) |
| `agent-catalog keygen [--private FILE] [--public FILE]` | Generate an Ed25519 key pair (PKCS#8/PKIX PEM); refuses to overwrite existing keys |
| `agent-catalog sign --key PRIVATE.pem [--key PRIVATE2.pem ...] [--output FILE] [--now RFC3339] <file>` | One `--key` writes a detached `<file>.sig`; two or more `--key` values write a multi-signature bundle `<file>.sig.json` (`agent-catalog.signatures/v1`) |
| `agent-catalog verify --public-key PUBLIC.pem [--public-key ...] [--threshold N] [--sig FILE] [--json] <file>` | Verify a single sidecar or a bundle with an M-of-N threshold (default: all supplied keys); understands catalog, mcpmap, agentir and AIG single-signature schemas |
| `agent-catalog rotate --old-key OLD.pem --new-key NEW.pem [--now RFC3339] <file...>` | Verify each file's existing signature with the old key, then re-sign into `<file>.sig.json` with the new key; refuses (writing nothing) on any mismatch |
| `agent-catalog doctor` | Offline self-test over synthetic fixtures (28 assertions: imports, CycloneDX AI-BOM, annotations, signing/threshold/rotation, AgentIR, expiry report, federation, webhook payload, HTTP handler) |
| `agent-catalog version [--json]` | Print version |
| `agent-catalog help` | Usage |

Flags may appear before or after positional arguments.

### `list` filters

| Flag | Meaning |
|---|---|
| `--kind agent\|mcp\|skill` | Restrict to one entity kind (`mcp_server`/`mcpserver` accepted as aliases for `mcp`) |
| `--text Q` | Substring search over IDs, names, URLs, owners, harnesses, tools, skills, tags, descriptions |
| `--source mcpmap\|aig\|agent-preflight\|agentir` | Filter by source (entries merged from multiple sources match any recorded source) |
| `--owner O` | Filter by owner (agents/MCP: `owner` or attestation owner; skills: owner or owning agent name) |
| `--environment E` | Filter by environment (e.g. `prod`, from AIG/graph data) |
| `--state STATE` | MCP server state (`candidate`, `reachable`, ...) |
| `--tag T` | Skills: tag or kind; agents: skill; MCP servers: tool name or server name |
| `--severity SEV` | Entries with a linked finding of that severity |
| `--exposed` | Only internet-exposed agents/MCP servers (skills have no exposure field and remain listed) |
| `--expired` | Only entries whose attestation expiry date is before today (UTC, or `--now`'s date) |
| `--expiring-before YYYY-MM-DD` | Only entries whose attestation expires on or before that date (includes already expired) |
| `--now RFC3339` | Fixed reference time for `--expired` (default: current UTC time) |
| `--limit N` | Maximum results per kind (default 1000) |

`list --out json` emits `{"query": {...}, "agents": [...], "mcp_servers": [...], "skills": [...]}`.

### Ownership annotations and expiring attestations

`annotate` sets manual ownership/attestation metadata on existing entries of any kind:

```sh
agent-catalog annotate --catalog catalog.json 'mcp:https://mcp.example.test/mcp' \
  --owner platform-sec --expires 2026-12-31 --note "annual review" --now 2026-12-22T00:00:00Z
```

- `--owner NAME` sets the entry's `owner` field and the attestation `owner` (re-imports never overwrite a non-empty owner).
- `--expires YYYY-MM-DD` sets the attestation expiry. Expiry is a UTC calendar date and is **inclusive**: the attestation is still valid on that date and becomes expired the next day. `--expired` compares the expiry date against the UTC date of now (or `--now`).
- `--note TEXT` stores a free-form note; `--clear-expiry` removes only the expiry; `--clear` removes the whole `attestation` object (the entry's `owner` stays).
- All IDs are resolved before anything is written: an unknown ID or invalid flag leaves the catalog untouched. `--now` pins the recorded `updated_at` and `catalog.updated_at` for deterministic output.
- Annotations are additive schema fields (`attestation: {owner, expires, note, updated_at}`) on agents, MCP servers and skills; catalogs without annotations remain valid `agent-catalog/v1`. Annotations survive re-imports and show up in `diff`, `show`, `export --out json`, text listing (`owner=... expires=... EXPIRED`) and `stats` (`attested`/`expired` counts).
- There is no signed attestation workflow yet: annotations record operator input in the catalog file, so protect the catalog with detached signatures (below) if you need tamper evidence.

### Expiry gate (`check`) and webhook notifications (`notify`)

`check` is the offline CI gate. It classifies every entry with an attestation expiry date relative to the UTC date of `--now` (default: current time):

```sh
agent-catalog check --catalog catalog.json --expiring-within 14 --now 2026-12-22T00:00:00Z --fail-on-expired
agent-catalog check --catalog catalog.json --expiring-within 14 --out json
```

- Exit codes: `0` clean (or expired entries present without `--fail-on-expired`), `2` expired attestations found and `--fail-on-expired` was set, `1` usage/IO error.
- `--expiring-within DAYS` reports not-yet-expired entries whose expiry is on or before today + DAYS (`0` = only expired entries). Expiry remains inclusive through the expiry date.
- Text output has one `expiry check:` summary line and one `EXPIRED`/`EXPIRING` line per entry; `--out json` emits `{generated_at, today, expiring_before, total, expired_count, expiring_count, valid_count, expired[], expiring[]}` with entries sorted by `(expires, kind, id)`.
- The `notify` payload embeds the same report under `schema: "agent-catalog.expiry-notification/v1"`.

`notify` POSTs the expiry summary as JSON to a generic webhook (Slack/Discord/Teams workflow URLs, a small relay, or an internal endpoint). It is the only command besides `serve` that performs network I/O, and only when `--webhook-url` is given:

```sh
agent-catalog notify --catalog catalog.json --webhook-url https://hooks.example.test/notify \
  --expiring-before 14 --token-file webhook.token --fail-on-expired
agent-catalog notify --catalog catalog.json --webhook-url https://hooks.example.test/notify --dry-run
```

- Payload: `{schema, tool, tool_version, generated_at, today, expiring_before, status, expired_count, expiring_count, expired[], expiring[], stats, summary}`. `status` is `expired` / `warning` / `ok`; `expired` and `expiring` are always arrays (never `null`); `stats` is the full `stats --json` summary (omitted with `--stats=false`); `summary` is always present.
- `--expiring-before DAYS` is the expiring window in days from today (default `7`, `0` = only expired entries) — the flag is a day count, not a date.
- Transport: `POST` with `Content-Type: application/json`, `User-Agent: agent-catalog`, `X-Agent-Catalog-Event: attestation-expiry`, and `Authorization: Bearer <token>` when `--token-file` (or a token) is configured. Redirects are never followed.
- Retries: up to `--attempts` (default `3`, 1–10) on network errors, `408`, `429` and `5xx`, with exponential backoff (500 ms, 1 s, ...); other `4xx` responses fail immediately. Each attempt is bounded by `--timeout` (default `10s`). A delivery succeeds only on `2xx`; otherwise exit `1`.
- Secrets: the bearer token is read from `--token-file` (file contents are never printed), never logged and redacted from error messages; URL userinfo, query and fragment are stripped from the printed success line.
- `--dry-run` prints the exact JSON payload to stdout without sending anything (and still honours `--fail-on-expired` with exit `2`).
- `--fail-on-expired` delivers (or prints) first, then exits `2` when any attestation is expired, so a scheduled job fails visibly after alerting.
- `.github/workflows/catalog-expiry.yml` is an example scheduled workflow (weekly cron + `workflow_dispatch`) that builds the binary, runs `check --fail-on-expired`, optionally calls `notify` when repository secrets `CATALOG_WEBHOOK_URL` / `CATALOG_WEBHOOK_TOKEN` are configured, and uploads the expiry reports. It never pushes to the repository.

### Read-only catalog server (`serve`)

`agent-catalog serve --catalog FILE [--listen 127.0.0.1:8090] [--token-file FILE]` loads the catalog once into an immutable in-memory snapshot and serves:

| Route | Response |
|---|---|
| `GET /healthz` | `{"status":"ok","service":"agent-catalog","version","schema","entries","read_only":true}` |
| `GET /api/stats` | Same counts as `stats --json` plus `read_only: true` |
| `GET /api/entries` | Filtered entries: `{"schema","query","counts","agents","mcp_servers","skills"}` (empty arrays are `[]`) |
| `GET /api/entries/<id>` | One full entry object (same shape as `show`), or `404 {"error":"entry not found","id"}` |
| `GET /` | One embedded offline HTML page listing and filtering entries (server-side search form) |

`/api/entries` accepts query parameters `kind`, `text` (alias `q`), `source`, `owner`, `environment`, `state`, `tag`, `severity`, `exposed`, `expired`, `expiring_before` (alias `expiring-before`), `limit` (1..10000, default 1000) and `now` (RFC3339, reference time for `expired`). Invalid values return `400 {"error":"..."}`.

Safety properties:

- **Loopback by default.** The default listener is `127.0.0.1:8090`. Binding a non-loopback address (including `0.0.0.0` or an empty host) is refused unless a bearer token is supplied via `--token-file FILE` or the `AGENT_CATALOG_TOKEN` environment variable (`--token-file` wins). When a token is configured, every route requires `Authorization: Bearer <token>` and returns `401` with `WWW-Authenticate` otherwise.
- **Read-only.** Only `GET` and `HEAD` are accepted; other methods return `405` with `Allow: GET, HEAD`. There are no write endpoints.
- **Offline HTML, text-only rendering.** The page is embedded in the binary, uses no CDN, no scripts, no images and no external requests; all catalog data is rendered through `html/template` auto-escaping. Responses send `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
- **Timeouts.** `ReadHeaderTimeout` 5s, `ReadTimeout` 10s, `WriteTimeout` 30s, `IdleTimeout` 60s, max header bytes 1 MiB. `SIGINT`/`SIGTERM` trigger a graceful shutdown.
- **Snapshot semantics.** Changes to the catalog file are picked up on restart only; the server never writes the catalog and performs no network calls of its own. TLS is not implemented in-process — put a TLS reverse proxy in front of any non-loopback listener.

### Signing and verification

Signatures are detached Ed25519 sidecars following the convention used by the sibling tools:

```json
{
  "schema": "agent-catalog.signature/v1",
  "algorithm": "ed25519",
  "key_id": "0123456789abcdef",
  "signed_at": "2026-12-22T00:00:00Z",
  "file": "catalog-export.json",
  "sha256": "<hex sha256 of the signed file bytes>",
  "signature": "<base64 Ed25519 signature over the raw file bytes>"
}
```

- Keys are PKCS#8/PKIX PEM files (`keygen` writes the private key with mode `0600`, public key `0644`, and refuses to overwrite). `key_id` is the first 8 bytes of `SHA-256(public key)` in hex.
- `sign <file>` writes `<file>.sig` (or `--output`), signing the raw bytes of the file. `verify <file> --public-key pub.pem` checks schema, algorithm, key ID, SHA-256 digest and the Ed25519 signature, failing closed on any mismatch or missing sidecar.
- `export --sign-key PRIVATE.pem --output FILE [--signed-at RFC3339]` signs the export as written (`FILE.sig`). `--sign-key` requires a file output (not stdout).
- `import --verify-key PUBLIC.pem [--require-signature]` verifies each artifact's `<artifact>.sig` before importing anything. With `--verify-key`, a present sidecar must verify or the import fails (no catalog is written); a missing sidecar is a warning unless `--require-signature` is set, in which case it is an error. `--require-signature` without `--verify-key` is rejected.
- `verify` (and therefore `import --verify-key`) also verifies signed source artifacts produced by sibling tools with the same pinned public key:
  - `mcpmap.signature/v1` and `agentir.signature/v1` — Ed25519 over raw file bytes, hex `key_id`.
  - `agent-identity-graph.signature/v1` — Ed25519 over the `snapshot_sha256` digest string, `key_id` prefixed `ed25519:`.
  - `aig.file-signature/v1` — Ed25519 over `"aig-file:" + sha256` for AIG exports, `key_id` prefixed `ed25519:`.
- agent-preflight reports have no signature format, so they can only be imported unverified (or wrapped/signed with `agent-catalog sign` as `agent-catalog.signature/v1`).

#### Multi-signature bundles (`agent-catalog.signatures/v1`)

Repeating `--key` on `sign` writes a multi-signature bundle at `<file>.sig.json` instead of a single `.sig` (one `--key` keeps the classic `<file>.sig` sidecar, unchanged):

```json
{
  "schema": "agent-catalog.signatures/v1",
  "algorithm": "ed25519",
  "file": "catalog-export.json",
  "sha256": "<hex sha256 of the signed file bytes>",
  "signatures": [
    {"key_id": "0123456789abcdef", "signed_at": "2026-12-27T00:00:00Z", "file": "catalog-export.json", "sha256": "<hex>", "signature": "<base64 Ed25519 over raw bytes>"}
  ]
}
```

- Every signature covers the raw bytes of the target file; `signatures` is sorted by `key_id`, each key appears at most once, and the bundle is written atomically only after all keys load.
- `verify --public-key A --public-key B [--public-key C ...] [--threshold N] <file>`: `--threshold` defaults to the number of **distinct** supplied public keys (all-of-N). With `--threshold N`, any N distinct supplied keys whose bundle signatures verify satisfy the policy. Duplicate `--public-key` values are counted once. Invalid thresholds (negative, or greater than the number of distinct keys) are rejected.
- When `--sig` is omitted, `verify` uses `<file>.sig.json` if it exists, otherwise `<file>.sig`. A single-signature `.sig` sidecar (agent-catalog or sibling schema) can only satisfy a threshold of 1; asking for 2-of-2 against a single sidecar fails closed.
- Bundles are parsed strictly (unknown fields rejected); a mismatched file digest, tampered signature, duplicate key entry, wrong algorithm/schema or too few valid signatures fails closed with a non-zero exit. `--json` emits `{schema, file, sha256, algorithm, signed_at, key_id, threshold, required, keys_supplied, verified_key_ids, signatures}`.
- `import --verify-key A --verify-key B ... [--threshold N]` applies the same policy to every artifact before importing anything: a `<artifact>.sig.json` bundle is verified with the threshold, otherwise `<artifact>.sig` (single signature, threshold must be 1), otherwise a warning unless `--require-signature` is set. A failed verification leaves the catalog untouched.

#### Key rotation (`rotate`)

```sh
agent-catalog rotate --old-key old-private.pem --new-key new-private.pem [--now RFC3339] <file...>
```

- Each file's existing sidecar (`<file>.sig.json` bundle, else `<file>.sig`) must verify with the old key; a wrong key, tampered file, same key, missing sidecar or bundle without a signature from the old key is refused.
- Multi-file rotation is all-or-nothing: every file is checked before any sidecar is written.
- The new `<file>.sig.json` contains the fresh signature from the new key plus any other signatures carried over from the previous bundle (still bound to the current file digest and still verified against their own keys). A previous single `<file>.sig` is removed after the bundle is written.
- Rotation is explicit and offline: there is no automatic key discovery, revocation list or transparency log.

---

## Importers and merge rules

### Format auto-detection

| Artifact | Detection |
|---|---|
| MCPMap inventory | `schema: "mcpmap.inventory/v1"` |
| Agent Identity Graph snapshot | `schema: "agent-identity-graph/v1"` or `agent-identity-graph.snapshot/v1` |
| agent-preflight report | `schema` starting `agent-preflight`, or JSON with `findings` + `target` |
| AgentIR case manifest | `schema: "agentir.case/v1"` |
| CycloneDX AI-BOM / SBOM | `bomFormat: "CycloneDX"` (specVersion `1.5` or `1.6` accepted; other versions fail with an explicit error) |
| Catalog file | `schema: "agent-catalog/v1"` — merged into the target catalog using the federation rules below (not imported as a source artifact) |

Unknown formats fail with an explicit error; use `--kind` to force a parser (`mcpmap`, `aig`, `agent-preflight`, `agentir`, `cyclonedx`, `catalog`).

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

**AgentIR case manifest (`agentir.case/v1`, `manifest.json`)**
- Each distinct non-empty `harness` in `files[]` becomes one coding-agent entry with ID `agent:agentir/<harness>`, `name: "<harness> (agentir)"`, `kind: coding-agent`, `harness`, `source: agentir`.
- Attributes record `agentir_artifacts` (file count for that harness), `agentir_categories` (sorted categories), plus `agentir_tool` and `agentir_case_created_at` when present. `first_seen`/`last_seen` come from the manifest `created_at` and per-file `collected_at`; an observation references the manifest basename.
- Only the manifest is read: evidence files listed in it are never opened, hashed or executed. Categories, original paths and evidence hashes are not copied into catalog entries beyond the counts/categories above.
- Files with no harness are validated (unique non-empty `id`) but do not create entries. Re-importing the same manifest is idempotent; importing another manifest for the same harness merges observations (existing attributes are kept, first import wins, consistent with the other importers).
- Malformed JSON, wrong schema, empty `files`, empty file `id` and duplicate file `id` fail cleanly without changing the catalog.

**CycloneDX AI-BOM (`bomFormat: "CycloneDX"`, specVersion 1.5 or 1.6)**

`examples/ai-bom.cdx.json` is a synthetic CycloneDX 1.6 AI-BOM. The importer validates `bomFormat`, `specVersion` (`1.5`/`1.6`), `metadata.component`, and that every component (recursively, including nested `components[]`) has a `name` or `bom-ref` **before** merging anything, so a malformed BOM never leaves a partially imported catalog. `metadata.component` is the BOM subject: it is not turned into an entry, but its `name@version` is recorded as `cdx_root_component`.

Mapping is deterministic and applied to every component in `components[]`:

| Condition (checked in this order) | Catalog entry |
|---|---|
| Property `cdx:ai:mcp` or `agentsec:mcp` truthy; or property `cdx:ai:protocol`/`agentsec:protocol`/`protocol` equal to `mcp`; or a `application`/`service`/`platform` component whose name, `bom-ref` or description contains `mcp` | **MCP server** |
| Property `cdx:ai:agent`, `agentsec:agent` or `cdx:ai:is-agent` truthy; or any other `application`/`service`/`platform` component | **Agent** |
| Anything else (`library`, `framework`, `machine-learning-model`, `data`, `file`, ...) | **Skill** |

- **MCP server**: ID `mcp:<normalized-url>` when an endpoint URL is known (`cdx:ai:endpoint`, `cdx:ai:url`, `agentsec:endpoint`, `agentsec:url`, `url`/`endpoint` property, else the first `externalReferences[].url`), otherwise `mcp:<name>`; `transport` from `cdx:ai:transport`/`agentsec:transport` (default inferred from the URL, else `unknown`/empty); `auth` from `cdx:ai:auth`/`agentsec:auth`/`auth`; `server_name` = component name, `server_version` = component version; `protocol_version` from `cdx:ai:protocol-version`/`agentsec:protocol-version`.
- **Agent**: ID `agent:<normalized-url>` when a URL is known, otherwise `agent:<component-type>/<name>`; `kind` = CycloneDX component type (`application`, `service`, `platform`, ...).
- **Skill**: `kind` = `model` (`machine-learning-model`), `dataset` (`data`), `library`, `framework`, or `skill` for other types; ID `skill:<owner>/<name>`.
- **Owner**: property `agentsec:owner`/`cdx:ai:owner`/`owner`, else the first non-empty of supplier name, publisher, author, group. **Provider**: publisher, else supplier.
- **Provenance attributes**: `cdx_type`, `cdx_bom_ref`, `cdx_version`, `cdx_group`, `cdx_purl`, `cdx_supplier`, `cdx_publisher`, `cdx_author`, `cdx_license`, `cdx_parent_ref` (for nested components), `cdx_root_component`, `cdx_spec_version`, `cdx_serial_number`, `cdx_hashes` (sorted `ALG:hex`), `cdx_sha256` (first SHA-256 hash), `cdx_properties` (every property verbatim, e.g. `cdx:ai:*`, `agentsec:*`), `cdx_external_references`, `description`.
- **Observation**: `{source: "cyclonedx", ref: <serialNumber or file basename>, url, first_seen, last_seen}`.
- **Attestation**: a valid `YYYY-MM-DD` value in property `agentsec:expires` (or `cdx:ai:expires`) becomes the entry's attestation expiry.
- **Merging**: entries merge with existing catalog entries through the regular identity rules (for example an AI-BOM `release-agent` with the A2A endpoint merges with the MCPMap/AIG entry, and `docs-mcp` at `https://mcp.example.test/mcp` merges with the MCPMap `docs` server); existing non-empty fields are kept, attributes/observations/tools/findings are unioned. Re-importing the same BOM is idempotent and produces an empty `diff`. `--kind cyclonedx` forces the parser.

### Cross-catalog federation (`merge` / `federate` / `import`)

`merge` (alias `federate`) merges one or more other `agent-catalog/v1` catalogs into a target catalog:

```sh
agent-catalog merge --catalog federated.json --source team-a.json --source team-b.json [--label NAME] [--now RFC3339]
agent-catalog import --catalog federated.json --label team-b team-b.json   # auto-detected catalog file
```

- Entries are merged by their existing catalog IDs (the identity rules already encoded in the source catalog), using the regular additive merge: empty fields filled, lists/tools/findings unioned and sorted, exposure monotonic, existing attributes win. Overlapping entries therefore collapse into one.
- Each federated entry gets an observation `{source: "federated", ref: <label>}` (no timestamp, so re-federation never duplicates it) and the label is appended to `attributes.federated_from` (sorted, deduplicated).
- Attestations are carried over: an entry without one adopts the source attestation; an existing attestation is kept.
- The source catalog is recorded in `sources[]` as `{kind: "federated", path, label, imported_at, sha256}`.
- `--label` sets the label for every source of that command; without it, a source that was itself federated from a single labeled catalog passes that label through, otherwise the source file basename is used. For `import`, `--label` applies to the `agent-catalog/v1` files on that command line.
- Output is deterministic (entries sorted by ID); re-merging the same sources with the same labels produces no diff. Source conflict resolution is "first wins" in `--source` order, consistent with the importer rule that existing non-empty fields are kept.
- A source that is not a valid `agent-catalog/v1` document fails the command with exit `1`.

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

- The catalog builder does **not** call MCPMap, AIG, agent-preflight or AgentIR binaries; it reads their JSON artifacts. This keeps the catalog portable and offline.
- To build the loop: `mcpmap` produces inventories (`--save-inventory`), `aig build --mcpmap inventory.json` produces a cross-linked snapshot, `agent-preflight` produces JSON reports, `agentir collect` produces a case manifest, and `agent-catalog import` merges them.
- Import, query, export, diff, signing, federation and doctor use no network, execute no paths/commands/URLs from artifacts and use no credentials. The only listener is the explicit read-only `serve` command (loopback by default), and the only outbound request is the explicit `notify --webhook-url` POST (bounded retries/timeouts; `--dry-run` sends nothing). Catalog entries are metadata, not verification of live state.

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
      "attestation": {"owner": "platform-sec", "expires": "2026-12-31", "note": "annual review", "updated_at": "2026-12-22T00:00:00Z"},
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

Catalog files are strict JSON (unknown fields rejected on load at every level), written atomically (temp file + rename), and sorted deterministically by ID. `attestation` is an optional additive field on agents, MCP servers and skills; catalogs written by v0.1.0 load unchanged. v0.3.0 only widens additive vocabularies inside `agent-catalog/v1`: `sources[].kind` and observation `source` accept `cyclonedx` and `federated`, source records gain an optional `label`, agents may carry a CycloneDX component type as `kind` (free-form string), and skills may use `kind` `model`, `dataset`, `library` or `framework`. `federated_from` lives inside `attributes`.

The document format is published as JSON Schema draft 2020-12 in [`schemas/agent-catalog.v1.schema.json`](schemas/agent-catalog.v1.schema.json) (schema id `agent-catalog/v1`; see [`schemas/README.md`](schemas/README.md) for the compatibility policy and the example fixture). It describes catalog files and `export --out json` output; `go test ./...` validates a freshly built catalog and a committed fixture against it, so schema drift fails CI. Changes within `agent-catalog/v1` are additive only; consumers should ignore unknown properties.

## Limits and roadmap

**Known limits (alpha):**
- **JSON catalog store only — a deliberate zero-dependency choice.** The project uses the Go standard library only, so there is no SQLite driver; catalogs are designed to be committed or stored as artifacts, merged via `import`/`merge`/`diff`, and served read-only from memory. For large multi-writer deployments, a database backend would be needed.
- The HTTP server is a read-only in-memory snapshot: no live reload (restart to pick up changes), no built-in TLS, no write API, no pagination beyond `limit`, and no user/role management beyond an optional single bearer token.
- Signing covers detached Ed25519 signatures with pinned public keys, M-of-N threshold policies over `agent-catalog.signatures/v1` bundles, and explicit offline rotation (`rotate`). There is no automatic key discovery, revocation list, transparency log or hardware-key support; annotations themselves are not individually signed (sign the catalog/export if you need tamper evidence).
- Source signature verification depends on the sibling tools' formats: MCPMap inventories (`mcpmap.signature/v1`), AgentIR manifests (`agentir.signature/v1`) and AIG snapshots/exports (`agent-identity-graph.signature/v1`, `aig.file-signature/v1`) are supported as single-signature sidecars; agent-preflight has no signature format and is imported unverified unless wrapped with `agent-catalog sign` (single `.sig` or `.sig.json` bundle).
- Importers support the documented artifact shapes; agent-preflight subcommand report formats vary, so only the mapped fields are captured and unmapped fields are not preserved. The AgentIR importer reads only `manifest.json` and derives harness-level coding agents, not individual sessions or findings.
- The CycloneDX importer maps components by the documented deterministic rules (MCP/agent markers, component type, name heuristics); it does not evaluate model cards, training-data provenance or arbitrary CycloneDX `formulation`/`declarations` sections, and only CycloneDX JSON 1.5/1.6 is accepted (no XML or 1.4).
- No live collection: MCPMap, AIG, agent-preflight, AgentIR and AI-BOM generators must run first and produce JSON. Network calls exist only in the explicit local `serve` listener and the explicit `notify --webhook-url` POST.
- URL-based identity is exact after trimming trailing `/` and lowercasing; URLs with differing schemes/hosts/paths are separate entries. Non-URL agents merge by name only.
- Observations retain first/last seen from artifact timestamps; the catalog does not track deletion history beyond what `diff` reports.
- Federation merges by catalog ID with "first wins" field values; it does not rename or re-key entries, resolve conflicting owners/attestations automatically (existing attestations are kept), or pull from remote catalogs (sources must be local files).
- Attestation expiry is a UTC date with no time-of-day granularity. `check` and `notify` evaluate it on demand or on a schedule you configure; there is no built-in daemon. Webhook delivery is at-least-once with bounded retries (no durable outbox, no dead-letter queue), and payloads are unsigned — use HTTPS and a token; `notify` does not verify TLS certificates beyond the Go defaults.
- Skills are a flat catalog of A2A agent-card skills, preflight skill declarations and CycloneDX model/dataset/library/framework components; there is no schema validation of skill capability contracts yet.

**Roadmap:**
- Additional importers: MCPMap A2A/agent JSON reports, AIG CSV/Neo4j exports, CycloneDX XML.
- Signed webhook payloads and a durable notification queue for multi-receiver delivery.
- Revocation/expiry metadata for signing keys and signed attestations.
- Richer skill schema (inputs/outputs, risk hints) and remote catalog federation.
- Server ergonomics: optional live reload from a read-only catalog path and TLS termination guidance.

See [CHANGELOG.md](CHANGELOG.md).

---

## Development

```sh
go test ./...
go vet ./...
go run ./cmd/agent-catalog doctor
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
```

Repo layout:

```text
cmd/agent-catalog/            # CLI (import, list, show, stats, export, diff, annotate, check, notify, merge/federate, serve, keygen, sign, verify, rotate, doctor, version)
internal/catalog/             # model, annotations/attestations, expiry report, deterministic store, importers (MCPMap/AIG/agent-preflight/AgentIR/CycloneDX), federation, query, diff, renderers
internal/server/              # read-only HTTP handler + embedded offline HTML page
internal/sign/                # Ed25519 keygen, detached signing/verification, signature bundles + M-of-N thresholds, rotation, sibling artifact schemas
internal/notify/              # expiry webhook payload + bounded-retry POST client
internal/selftest/            # offline doctor fixtures and checks (28 assertions)
internal/schemacheck/         # stdlib-only JSON Schema validator + catalog schema tests
schemas/                      # published agent-catalog/v1 JSON Schema, README and testdata fixture
examples/                     # synthetic MCPMap inventory, AIG snapshot, agent-preflight report, AgentIR manifest and CycloneDX AI-BOM
Formula/agent-catalog.rb      # Homebrew formula (tap: Amirhosseing/agent-catalog)
bucket/agent-catalog.json     # Scoop manifest (bucket: Amirhosseing/agent-catalog)
packaging/winget/             # winget singleton manifest (Amirhosseing.AgentCatalog; submission is manual)
scripts/build-release.sh      # cross-platform release archive builder
scripts/make-sbom.py          # CycloneDX 1.5 SBOM generator + checksums writer for release archives
scripts/update_packaging.py   # refresh Formula/bucket/winget version, URLs and SHA-256 from checksums.txt
.github/workflows/            # ci (Linux/Windows/macOS-Intel), catalog-expiry (scheduled check/notify example), CodeQL, OpenSSF Scorecard, release (SBOM + attest + cosign)
```

Tests use temporary directories and synthetic fixtures only; no network calls or real data. `go test ./...` includes schema validation (`internal/schemacheck`) of a freshly built catalog and the committed fixture. Read [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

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
