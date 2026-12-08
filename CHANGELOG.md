# Changelog

All notable changes are recorded here. PQCShift follows [Semantic Versioning](https://semver.org/); before
1.0, minor versions may change interfaces.

## 0.1.0 (2026-12-08)

First release.

- The project is named PQCShift (formerly PQShift): the package and command are `pqcshift`, the config
  file is `pqcshift.yaml`, the baseline lives in `.pqcshift/` and SARIF rule IDs start with `pqcshift/`.
  The website is pqcshift.dev. The old npm name `pqshift` is held by the project and points to `pqcshift`.

- Discovery for JavaScript, TypeScript, Python, Java and Go on syntax trees with binding resolution and
  constant propagation; PEM certificates and keys; npm, PyPI, Go module and Maven/Gradle manifests.
- Java: JCA/JCE and JSSE (algorithm strings, provider defaults, `initialize`/`init` folded into one
  finding, RSA key transport from `WRAP_MODE`), Bouncy Castle lightweight API, Auth0 java-jwt, JJWT.
- Go: the `crypto/*` standard library including `crypto/mlkem` and HPKE, `tls.Config` literals and
  fields, `golang.org/x/crypto`, golang-jwt, `filippo.io/hpke` and Cloudflare CIRCL.
- OpenSSH: `sshd_config` and `ssh_config` (including drop-ins and templates) algorithm lists and host
  keys, with the hybrid `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `sntrup761x25519` and
  ML-DSA key types; `authorized_keys`, `known_hosts` and `.pub` keys (type and size only).
- nginx and Apache httpd: TLS protocol versions, cipher strings and key exchange groups, for servers and
  proxied upstream connections, with OpenSSL's `!` exclusion rules for cipher strings.
- Separate quantum and classical status with reasons; purpose from API evidence; hybrid key exchange.
- Policy packs: `pqcshift-baseline`, `nist-ir-8547` (default), `us-omb-m-26-15`, `cnsa-2.0`,
  `nsa-pp-26-4956` (NSA's December 2026 immediate-actions advisory, read from the PDF); `cnsa-2.0` flags
  every cipher, hash, MAC and key-derivation hash outside the CNSA 2.0 table; phased levels
  and `--as-of`; custom packs; suppressions with expiry.
- Purpose-aware migration advice and a Markdown plan.
- Baseline, diff and verify with per-finding verdicts and regressions.
- Outputs: terminal, JSON, CycloneDX 1.7 CBOM (algorithms, protocols, certificates, libraries), SARIF 2.1.0.
- Read-only MCP server with seven tools.
- Single-file npm bundle with no runtime dependencies, published with npm provenance.
- Website at pqcshift.dev with an in-browser playground running the same engine.
- MIT License.
