# Contributing to Agent Catalog

Thanks for helping build an offline, deterministic registry for agents, MCP servers and skills.

## Safety invariants

- **Offline by default.** Import, query, export, diff, federation, signing and doctor must never use the network. Do not add network calls or telemetry. The only network-capable components are the explicit, read-only `serve` command (binds loopback by default, never writes the catalog) and the explicit `notify --webhook-url` POST (bounded retries/timeouts, never follows redirects, never logs tokens, `--dry-run` sends nothing).
- **No execution.** Never execute commands, paths, URLs or code found in imported artifacts. Everything is parsed as data.
- **No secrets.** Never include real credentials, tokens, customer names or engagement inventories in fixtures, examples, tests or issues. Use synthetic domains, account IDs and demo names. Webhook tokens come from `--token-file` and must never appear in logs, errors or output.
- **Strict, deterministic storage.** Catalog JSON has a fixed schema; unknown fields must be rejected on load, output sorted deterministically, writes atomic. No timestamps that change between identical runs unless supplied (`--now`).
- **Tests use temp dirs and synthetic fixtures only.** No public targets, no real agent/MCP configs. Webhook tests use `httptest` on loopback.
- **No silent merging of unrelated entities.** Identity rules must be deterministic and documented; merges (import, federation) are additive and keep observations/provenance.
- **Fail closed on signatures.** Verification, threshold policies and rotation must reject anything they cannot verify, count each key once, and write nothing on failure.

## Development setup

Requires Go **1.27.5+**. No third-party dependencies.

```sh
git clone https://github.com/Amirhosseing/agent-catalog.git
cd agent-catalog

go test ./...
go vet ./...
go run ./cmd/agent-catalog doctor
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
```

`doctor` imports synthetic MCPMap inventory, AIG snapshot and agent-preflight report fixtures into a temp catalog and checks 28 assertions (22 from v0.2: counts, cross-linking/merge, filters, determinism, idempotent re-import, Ed25519 sign/verify and tamper rejection, annotations/expiry filters, AgentIR import, the read-only HTTP handler; plus 6 v0.3 checks: CycloneDX AI-BOM import, expiry report classification, 2-of-3 multi-signature threshold verification, key rotation, catalog federation and the webhook notify payload/retry against an in-memory `httptest` server).

`go test ./...` also runs `internal/schemacheck`: it validates `schemas/testdata/catalog.json` and a freshly built catalog from `examples/` against the published `schemas/agent-catalog.v1.schema.json`, and checks that malformed documents are rejected. If you change catalog JSON fields in `internal/catalog/model.go`, update the schema (additive `agent-catalog/v1` changes only; see `schemas/README.md`) and the tests.

Release tooling: `scripts/build-release.sh` builds the five platform archives and `scripts/make-sbom.py --dist dist --tool "Agent Catalog" --version <semver>` generates the CycloneDX 1.5 SBOMs and rewrites `checksums.txt`. Check a local build with:

```sh
bash scripts/build-release.sh
python3 scripts/make-sbom.py --dist dist --tool "Agent Catalog" --version 0.3.0
python3 -m py_compile scripts/make-sbom.py scripts/update_packaging.py
```

The release workflow then attests provenance, signs with keyless cosign, verifies signatures/attestations, and only then publishes the GitHub Release. Workflow actions must stay pinned to full commit SHAs. CI also runs CodeQL (`.github/workflows/codeql.yml`) and OpenSSF Scorecard (`.github/workflows/scorecard.yml`).

## Repository layout

| Path | Purpose |
|---|---|
| `cmd/agent-catalog/` | CLI (`import`, `list`, `show`, `stats`, `export`, `diff`, `annotate`, `check`, `notify`, `merge`/`federate`, `serve`, `keygen`, `sign`, `verify`, `rotate`, `doctor`, `version`) |
| `internal/catalog/` | Model, annotations/attestations, expiry report, strict store, importers (MCPMap/AIG/agent-preflight/AgentIR/CycloneDX), federation, query, diff, renderers |
| `internal/server/` | Read-only HTTP handler, JSON API and embedded offline HTML page |
| `internal/sign/` | Ed25519 keygen, detached signing/verification, signature bundles + M-of-N threshold verification, rotation, sibling artifact signature schemas |
| `internal/notify/` | Expiry webhook payload and bounded-retry POST client |
| `internal/selftest/` | Offline doctor self-test |
| `internal/schemacheck/` | Stdlib-only JSON Schema validator and catalog schema tests |
| `schemas/` | Published `agent-catalog/v1` JSON Schema, README and testdata fixture |
| `examples/` | Synthetic source artifacts used by docs, tests and CI demo (incl. `ai-bom.cdx.json`) |
| `scripts/build-release.sh` | Cross-platform release archives |
| `scripts/make-sbom.py` | CycloneDX 1.5 SBOMs for release archives + `checksums.txt` |
| `.github/workflows/catalog-expiry.yml` | Example scheduled expiry gate (`check --fail-on-expired`, optional `notify` webhook) |

## Adding an importer

1. Add the artifact schema detection in `DetectKind`/`detect.go` if a new JSON shape is introduced.
2. Implement `import<Kind>` in `internal/catalog/import.go` and wire it in `ImportBytes`.
3. Map to the existing `Agent`, `MCPServer`, `Skill` and `FindingRef` entities; do not invent new top-level entity kinds without a schema version bump.
4. Use deterministic IDs (`MCPServerID`, `AgentID`, `SkillID`) and record `Observation{Source: ...}`.
5. Add unit tests in `internal/catalog/catalog_test.go` with synthetic fixtures (including malformed JSON / wrong schema paths) and update `examples/` and `selftest` if the importer is part of the default doctor flow.
6. Update README (importer + merge rules) and CHANGELOG.

## Adding a query filter

1. Add the field to `catalog.Query` and apply it in `Catalog.Search` for each affected entity kind.
2. Add the CLI flag in `cmdList` with a clear help string.
3. Add tests covering match and non-match.
4. Update README filter table.

## Modifying identity/merge rules

- Identity changes affect existing catalogs; bump or document carefully and add a migration note in `CHANGELOG.md`.
- Keep merges additive: fill empty fields, union lists, keep observations, propagate exposure monotonically.
- Update `doctor` and tests for expected counts.

## Adding a signature format or server route

- Source artifact signature schemas are verified in `internal/sign.VerifyBytes`; add a schema case there with tests for valid, tampered and wrong-key cases. Signatures are detached `<file>.sig` sidecars (single) or `<file>.sig.json` bundles (`agent-catalog.signatures/v1`, verified by `VerifyBundleBytes`/`VerifyThresholdFile`); verification must fail closed and threshold policies must never count a key twice.
- New server routes belong in `internal/server` with tests using `httptest`. Keep the server read-only (`GET`/`HEAD` only), escape all catalog data through `html/template`, keep the HTML page free of external resources/scripts, and preserve the CSP/security headers.
- Schema changes must be additive fields with `omitempty` (or additive enum values for `source`/`kind`) so existing `agent-catalog/v1` catalogs keep loading. Update `schemas/agent-catalog.v1.schema.json`, `internal/schemacheck` tests and regenerate `schemas/testdata/catalog.json` when catalog output changes.

## Adding or changing a network-capable command

- Only `serve` and `notify` may perform network I/O, and only when explicitly invoked. `notify` must bound retries and timeouts, never follow redirects, never log tokens or URL credentials, honour `--dry-run`, and exit non-zero on failure (`2` for `--fail-on-expired`). Tests must use `httptest` on loopback with injected backoff sleeps.

## Federation rules

- `Federate`/`FederateFile` merge another `agent-catalog/v1` catalog by existing entry IDs with the regular additive merge; labels go into `observations` (`source: federated`, `ref: label`), `attributes.federated_from` and `sources[]` (`kind: federated`, `label`). Re-federating the same sources must be idempotent; keep tests for overlap, labels, deterministic order and idempotency.

## Code style

- `gofmt -w cmd internal`, `go vet ./...`, `go test ./...`, `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...`.
- Deterministic output: sorted slices, no map-order dependence in rendered text/JSON.
- Conventional commits: `feat(import):`, `feat(query):`, `fix(store):`, `docs:`, `test:`, `ci:`.

## Pull request checklist

- [ ] `go test ./...` and `go vet ./...` pass.
- [ ] `go run ./cmd/agent-catalog doctor` reports `status: OK`.
- [ ] Examples/CI assertions still pass; docs/CHANGELOG updated.
- [ ] No real inventories, agent/MCP configs, credentials or customer data included.
- [ ] New artifact shapes have malformed-input tests and clean error messages.

## Community expectations

Be precise and kind. A catalog is only useful if its IDs, merges and provenance are trustworthy; prefer an explicit warning or error over a silent guess.
