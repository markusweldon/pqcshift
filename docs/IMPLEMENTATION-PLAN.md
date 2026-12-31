# Implementation plan

PQCShift is **alpha**. The engine, CLI, outputs and MCP server are built and tested; interfaces may still
change before 1.0. Requirement numbers refer to the [PRD](PRD.md).

## Phase 0: foundations (done)

- [x] Canonical model: Observation → Finding, quantum and classical status kept separate (`src/core/model.ts`)
- [x] Algorithm registry with CycloneDX primitives, SP 800-57 strength equivalences, NIST PQC categories and references
- [x] Name normalization: OpenSSL, JOSE, Web Crypto, TLS groups, key types, curves
- [x] File discovery: `.gitignore`, default excludes, size and file limits, binary sniffing, no symlinks, scope classification (R5, R6)
- [x] Threat model ([THREAT-MODEL.md](THREAT-MODEL.md))

## Phase 1: discovery and classification (done)

- [x] JavaScript/TypeScript front-end on Babel with scopes, hoisting, shadowing and constant propagation (R1)
- [x] Python front-end on Lezer with two-pass binding collection (R2)
- [x] Rules for 10 JavaScript and 8 Python libraries, including ML-KEM/ML-DSA ([RULES.md](RULES.md))
- [x] PEM certificates, public keys, PKCS#8/PKCS#1/SEC1/OpenSSH private keys (type and size only) (R3)
- [x] npm and PyPI manifests (R4)
- [x] Purpose from API evidence, `unknown` otherwise (R8); hybrid detection and notes (R9)
- [x] Annotated corpus with positive and negative cases for every rule; precision/recall benchmark

## Phase 2: policy, planning, verification (done)

- [x] Policy packs: baseline, NIST transition schedule, OMB M-26-15, CNSA 2.0, NSA PP-26-4956; phased levels; `--as-of` (R10, R11)
- [x] `pqcshift.yaml`, custom packs, suppressions with expiry (R12); exit codes (R13)
- [x] Purpose-aware migration advice and Markdown plan (R14, R15); scenario section from user input only (R16)
- [x] Fingerprints, baseline, diff, verify with verdicts and regressions (R17–R19)

## Phase 3: outputs, CLI, agents (done)

- [x] JSON, CycloneDX 1.7 CBOM (algorithms, protocols, certificates, libraries), SARIF 2.1.0, validated against official schemas (R20, R21)
- [x] CLI: `scan`, `inventory`, `explain`, `plan`, `export`, `policy`, `baseline`, `diff`, `verify`, `init`, `mcp`
- [x] Read-only MCP server with seven tools and workspace confinement (R22)
- [x] Single-file bundle with no runtime dependencies and generated third-party licenses (R23)

## Phase 4: release (in progress)

- [x] Hand-reviewed scans of six public repositories ([REAL-WORLD.md](REAL-WORLD.md))
- [x] Documentation set
- [x] CI: typecheck, tests, build, bundle smoke test, generated-docs drift
- [ ] Publish to npm with provenance
- [ ] GitHub Action wrapper (`uses: markusweldon/pqcshift@v0`) (R24)
- [x] Website with an in-browser demo running the same engine (`site/`, `npm run site:dev`)

## Phase 5: coverage (next)

Ordered by how much real code each unlocks:

1. **Go** (`crypto/*`, `golang.org/x/crypto`), with Go's standard library hybrid TLS defaults.
2. **Java** (JCA/JCE, Bouncy Castle).
3. **Configuration**: OpenSSL `openssl.cnf`, nginx/Apache TLS (done), `sshd_config` (done), HAProxy, Kubernetes TLS secrets.
4. **Lockfiles**: resolved versions of cryptographic libraries, and whether they support ML-KEM.
5. **Cross-file constants** in JavaScript/TypeScript and Python.
6. Rust, C#, C/C++ via the same IR.

## Phase 6: agents and organizations (later)

- Optional AI purpose triage for `unknown` findings, as a separate step whose output is re-checked by the
  engine and never changes a finding's facts.
- OpenFix integration tests: PQCShift SARIF in, OpenFix patch, `pqcshift verify` gate.
- Aggregating CBOMs across repositories.

## Quality gates for every release

- All tests pass; CBOM and SARIF validate against the vendored official schemas.
- Corpus precision and recall stay at 100%; any new rule ships with positive and negative cases.
- The real-world scans are re-run and every new production finding is reviewed by hand.
- `docs/RULES.md` regenerated (a test fails if it drifts).
