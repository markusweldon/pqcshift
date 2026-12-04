# Changelog

All notable changes are recorded here. PQShift follows [Semantic Versioning](https://semver.org/); before
1.0, minor versions may change interfaces.

## 0.1.0 (unreleased)

First release.

- Discovery for JavaScript, TypeScript and Python on syntax trees with binding resolution and constant
  propagation; PEM certificates and keys; npm and PyPI manifests.
- Separate quantum and classical status with reasons; purpose from API evidence; hybrid key exchange.
- Policy packs: `pqshift-baseline`, `nist-ir-8547` (default), `us-omb-m-26-15`, `cnsa-2.0`; phased levels
  and `--as-of`; custom packs; suppressions with expiry.
- Purpose-aware migration advice and a Markdown plan.
- Baseline, diff and verify with per-finding verdicts and regressions.
- Outputs: terminal, JSON, CycloneDX 1.7 CBOM (algorithms, protocols, certificates, libraries), SARIF 2.1.0.
- Read-only MCP server with seven tools.
- Single-file npm bundle with no runtime dependencies, published with npm provenance.
- Website at pqshift.dev with an in-browser playground running the same engine.
- MIT License.
