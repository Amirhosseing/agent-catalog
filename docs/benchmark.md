# Benchmark and evidence method

Use temporary catalogs and committed synthetic fixtures. No external registry, webhook or live service is needed for the core evidence run.

```sh
go test -count=1 ./...
go build -o bin/agent-catalog ./cmd/agent-catalog
./bin/agent-catalog doctor
./bin/agent-catalog import --catalog catalog.json \
  examples/mcpmap-inventory.json examples/aig-snapshot.json examples/agent-preflight-report.json
./bin/agent-catalog stats --catalog catalog.json
./bin/agent-catalog check --catalog catalog.json --now 2026-12-22T00:00:00Z --fail-on-expired
```

The v0.3.0 doctor run exercises 28 assertions covering AI-BOM import, expiry gating, threshold signatures, rotation, federation and webhook retry behavior. Passing these assertions establishes the included synthetic behavior, not production interoperability or external adoption.

For performance measurements, record the commit, OS/arch, Go version, number and size of input records, command, repetitions and raw output. Import/merge/query/signing should be measured separately with generated non-sensitive data. The webhook receiver must be local and synthetic; its tests do not establish delivery guarantees against third-party services. Consult the README for exact expiry, signature and federation limits.
