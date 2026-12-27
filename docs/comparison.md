# Comparison and scope

Agent Catalog merges selected facts from the Agent Security Stack into a deterministic local inventory of agents, MCP servers and skills. It is not a universal asset-management system, an MCP client registry or an authority that independently validates imported findings.

| Tool / standard | Primary focus | Relationship |
|---|---|---|
| [CycloneDX](https://cyclonedx.org/) | Standardized software/AI bill-of-materials documents | An import/exchange format. Imported AI-BOM evidence is mapped to catalog records; it is not a complete implementation of every CycloneDX use case. |
| Software asset/inventory platforms | Broad IT asset lifecycle, ownership and discovery | Different scope. Agent Catalog handles its documented AI-agent entity model and imports rather than general enterprise discovery. |
| MCP registries | Discovery/distribution metadata for MCP servers | Complementary. Agent Catalog combines local/offline evidence from several stack tools and adds local attestation/federation workflows. |
| Sigstore/cosign | Container and artifact signing/verification | Different trust domain. Agent Catalog uses Ed25519 for its catalog snapshot/signature bundles and does not replace OCI signing infrastructure. |

See the [README](../README.md) for supported imports, key rotation and expiry semantics. The tool verifies signatures over the documented catalog payload; it does not prove the operational truth of externally supplied records. Adjacent products evolve, so this is a scope comparison rather than a comprehensive feature matrix.
