# Changelog

All notable changes are recorded here. PQCShift follows [Semantic Versioning](https://semver.org/); before
1.0, minor versions may change interfaces.

## 0.2.0 (2026-12-31)

**NIST accelerated its schedule on December 30, 2026, and PQCShift now uses the new dates.**

- New default pack `nist-transitions`, from
  [NIST's transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) and tested against
  the data file NIST publishes. Curves below 384 bits, including P-256 and Ed25519, are deprecated now and an
  error from 2028; RSA, Diffie-Hellman and larger curves are deprecated after 2028 and an error from 2033.
- **May fail a build that passed before:** what NIST already disallows is now an error by default. That is DSA,
  RSA and Diffie-Hellman below 2048 bits, P-192, and RSA, ECDSA or DSA signatures over SHA-1. HMAC, HKDF and
  PBKDF2 over SHA-1 are now warnings.
- Calls that only verify or decrypt existing data are capped at a warning (NIST's "legacy use").
- **Finds pairing-based cryptography**, which the joint statement by ODNI, ONCD, NSA, CISA and NIST ranks among
  the most vulnerable: BLS signatures, pairings on BLS12-381, BN254 and related curves, and Groth16 and PLONK
  proofs, in the common JavaScript, Python, Java and Go libraries. It is an error by default, including when
  verifying, and a warning in `nsa-pp-26-4956`.
- Go: calls with explicit type arguments (`bls.Sign[K](...)`) and on `new(pkg.Type)` are resolved.
- `nist-ir-8547` stays available but is marked superseded, and a scan that uses it says so. If your
  `pqcshift.yaml` lists it, replace it with `nist-transitions`.
- Fix advice never suggests P-256 or Ed25519 as an interim step any more: the interim curve is P-384.
- The migration plan orders key establishment, then signatures, by the earliest deadline.
- Custom packs can use `curve`, `exceptCurve`, `notKeySizeBelow`, `notRuleId`, `legacyLevel` and `supersededBy`.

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
