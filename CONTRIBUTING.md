# Contributing to Agent Catalog

Thanks for helping build an offline, deterministic registry for agents, MCP servers and skills.

## Safety invariants

- **Offline only.** Import, query, export, diff and doctor must never use the network. Do not add network calls or telemetry.
- **No execution.** Never execute commands, paths, URLs or code found in imported artifacts. Everything is parsed as data.
- **No secrets.** Never include real credentials, tokens, customer names or engagement inventories in fixtures, examples, tests or issues. Use synthetic domains, account IDs and demo names.
- **Strict, deterministic storage.** Catalog JSON has a fixed schema; unknown fields must be rejected on load, output sorted deterministically, writes atomic. No timestamps that change between identical runs unless supplied (`--now`).
- **Tests use temp dirs and synthetic fixtures only.** No public targets, no real agent/MCP configs.
- **No silent merging of unrelated entities.** Identity rules must be deterministic and documented; merges are additive and keep observations/provenance.

## Development setup

Requires Go **1.27.5+**. No third-party dependencies.

```sh
git clone https://github.com/Amirhosseing/agent-catalog.git
cd agent-catalog

go test ./...
go vet ./...
go run ./cmd/agent-catalog doctor
```

`doctor` imports synthetic MCPMap inventory, AIG snapshot and agent-preflight report fixtures into a temp catalog and checks 15 assertions (counts, cross-linking/merge, filters, determinism, idempotent re-import).

## Repository layout

| Path | Purpose |
|---|---|
| `cmd/agent-catalog/` | CLI (`import`, `list`, `show`, `stats`, `export`, `diff`, `doctor`, `version`) |
| `internal/catalog/` | Model, strict store, importers (MCPMap/AIG/agent-preflight), query, diff, renderers |
| `internal/selftest/` | Offline doctor self-test |
| `examples/` | Synthetic source artifacts used by docs, tests and CI demo |
| `scripts/build-release.sh` | Cross-platform release archives + checksums |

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

## Code style

- `gofmt -w cmd internal`, `go vet ./...`, `go test ./...`.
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
