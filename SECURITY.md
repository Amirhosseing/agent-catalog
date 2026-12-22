# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | Yes (alpha) |
| 0.1.x | No (superseded by 0.2.0) |
| < 0.1 | No |

Agent Catalog is alpha software. Fixes are applied to the latest release and `main`.

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository (**Security → Advisories → Report a vulnerability**). If unavailable, contact the maintainer through the GitHub profile linked in the repository sidebar.

Include:

- Affected version/commit and OS.
- Vulnerability description and impact.
- Minimal reproduction using synthetic artifact JSON and temporary directories (no real inventories, agent/MCP configs, credentials or customer data).
- Whether the issue affects parsing/import, merge/identity rules, query/filter output, storage/atomic writes, diff, exports/CSV injection, CLI handling, signature verification or the read-only HTTP server.
- For server issues, include the listen address class (loopback or non-loopback with bearer token), the route and whether CSP/escaping or auth was bypassed.

You can expect acknowledgment within a few days and a coordinated disclosure timeline after triage.

## In scope

- Code execution, command execution or network access triggered by imported artifacts (importers must treat all input as untrusted data). Only the explicit `serve` command may listen on a socket.
- Panics, unbounded memory/time or path traversal from crafted JSON/catalog files or HTTP requests.
- Server issues: binding a non-loopback address without a bearer token, missing/constant-time bearer checks, non-GET/HEAD methods mutating state, XSS/HTML injection in the embedded page, CSP/security-header regressions, external resource loads (CDN/scripts/images) in the HTML page, unbounded request parameters.
- Signature verification bypasses: accepting tampered files, wrong keys, unknown schemas/algorithms, missing sidecars with `--require-signature`, or importing/writing a catalog after a failed verification; private key file permissions; key overwrite.
- Annotation integrity: unknown IDs or invalid dates partially modifying a catalog, expiry filter boundary errors, annotations silently dropped on re-import.
- Catalog corruption, non-deterministic output, silent dropping/overwriting of entries during merge/re-import or duplicate IDs.
- Unsafe report/CSV/Markdown/JSON output (for example spreadsheet formula injection in CSV exports from untrusted names, unescaped Markdown cells).
- Secrets leaked into catalog entries from malformed artifacts in violation of documented mapping.
- Supply-chain issues in workflows, release script/action configuration.
- Scans/imports mutating input artifacts (they must be read-only).

## Out of scope

- False positives/negatives in imported findings from sibling tools (report to that project).
- Catalog contents reflecting stale/false external observations (catalogs record provenance only).
- Threat models that assume the operator's signing key or catalog file is already compromised, or that rely on annotations as cryptographic attestations (they are not individually signed).
- Missing TLS termination in `serve` when deliberately exposed beyond loopback behind an operator-managed proxy; lack of live reload; lack of multi-user roles/key rotation/revocation (documented limitations).
- Documented limitations (JSON-only store by design, exact URL identity normalization, unmapped agent-preflight fields, manifest-level AgentIR import, no live collection).
- Attacks requiring the operator to pass malicious catalog files and then trust them without review.

## Safe harbor

We will not pursue legal action against researchers who make a good-faith effort to avoid privacy violations, service interruption and unauthorized target traffic while testing this project. Use only synthetic artifacts, temp directories and local resources.
