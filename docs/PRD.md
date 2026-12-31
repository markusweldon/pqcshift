# PQCShift: product requirements

**Status:** v0.1 (alpha) implemented. This document states what PQCShift is for and what it must do; the
[implementation plan](IMPLEMENTATION-PLAN.md) tracks what is built.

## Problem

NIST has deprecated elliptic curves below 384 bits (P-256, Ed25519) and disallows them after 2027; RSA,
Diffie-Hellman and larger curves are deprecated after 2028, with disallowance planned after 2032 (schedule of
December 30, 2026). US federal high value assets have their own deadlines, and CNSA 2.0 sets 2030–2033 for
national security systems. Data encrypted with classical key exchange today can be recorded
now and decrypted later.

Every engineering organization therefore has to answer three questions, repeatedly, for code that changes
every day:

1. **Where is our cryptography, and what is it for?** Not just "RSA appears here", but "this RSA key signs
   session tokens" versus "this one wraps data keys". The migration target depends on the purpose.
2. **What do we fix first, and to what?** Broken cryptography today (MD5, DES, ECB) comes before quantum
   work; key exchange comes before signatures because of harvest-now-decrypt-later; the target must fit the
   purpose (ML-KEM for key establishment, ML-DSA or SLH-DSA for signatures).
3. **Is it actually done?** A change from RSA to ECDSA is not a post-quantum migration. A change from
   an RSA signature to ML-KEM is wrong. Neither people nor AI agents should be able to claim a migration
   is complete without evidence.

Existing tools mostly answer the first question by pattern matching, often merge quantum and classical
risk into one score, and rarely verify a fix. See [COMPETITIVE-ANALYSIS.md](COMPETITIVE-ANALYSIS.md).

## Users

| User | Needs |
|---|---|
| **Application engineer** | Run one command, see what matters in their service, get a concrete change to make |
| **Security / AppSec engineer** | Inventory across repositories, policy gates in CI, results in GitHub code scanning, accepted risks with expiry |
| **Platform / compliance lead** | A CBOM per release, mapping to NIST / OMB / CNSA dates, a plan leadership can read |
| **AI coding agent** | Structured, trustworthy tools to find, explain, change and verify; guardrails against false "done" |

## Principles

1. **Local-first and deterministic.** No network, no account, no telemetry. The same input gives the same
   findings and fingerprints. AI is optional and outside the engine: models propose, code verifies.
2. **Evidence over scores.** No readiness score. Every finding carries its evidence, how the algorithm was
   established (`resolved`, `api-implied`, `library-default`, `unresolved`), and a reason for each status.
3. **Purpose before target.** No migration target without an established purpose.
4. **Say what is not covered.** Unsupported languages, skipped files, parse errors and runtime decisions
   are reported in every scan.
5. **Standards as data.** Policies are versioned packs with sources, verification status and dates.
6. **Safe on hostile input.** The scanned repository is untrusted. See [THREAT-MODEL.md](THREAT-MODEL.md).

## Requirements

### Discovery (must)

- R1. JavaScript and TypeScript (Node `crypto`, Web Crypto, `node:tls`, jsonwebtoken, jose, node-forge,
  crypto-js, tweetnacl, @noble/curves, @noble/post-quantum) using syntax trees with binding resolution.
- R2. Python (hashlib, hmac, cryptography including ML-KEM/ML-DSA, PyCryptodome, PyJWT, python-jose,
  liboqs-python, ssl) using syntax trees with binding resolution.
- R2a. Java (JCA/JCE, JSSE, Bouncy Castle lightweight API, java-jwt, JJWT) and Go (`crypto/*` including
  ML-KEM and HPKE, `tls.Config`, `golang.org/x/crypto`, golang-jwt, CIRCL) using syntax trees with binding
  resolution.
- R2b. Pairing-based cryptography in all four languages: BLS signatures, pairings, and Groth16 and PLONK
  proofs, from the common libraries.
- R3. PEM certificates and keys: algorithm, size, signature hash, validity; private keys by type and size
  only.
- R3b. OpenSSH configuration (`sshd_config`, `ssh_config`, drop-ins and templates): every algorithm listed for
  key exchange, host and user keys, ciphers and MACs, including hybrid post-quantum ones; `authorized_keys`,
  `known_hosts` and `.pub` keys by type and size only.
- R3c. nginx and Apache httpd TLS configuration: protocol versions, cipher strings and key exchange groups,
  for the server and for proxied upstream connections.
- R4. Cryptographic libraries declared in npm and PyPI manifests.
- R5. Respect `.gitignore`; skip vendored dependencies, build output, binaries and oversized files, and
  report what was skipped.
- R6. Classify test, example and vendored code separately from production code.

### Classification (must)

- R7. Separate quantum status (vulnerable, resistant, reduced, hybrid, unknown) and classical status
  (broken, weak, acceptable, unknown), each with a one-line reason and references.
- R8. Purpose from the API only; `unknown` when the source does not prove it.
- R9. Recognize hybrid key exchange (X25519MLKEM768) and flag classical halves next to ML-KEM.

### Policy (must)

- R10. Built-in packs: classical baseline, the NIST transition schedule (default), OMB M-26-15, CNSA 2.0 and NSA PP-26-4956 (opt in).
- R11. Phased levels evaluated as of a date; `--as-of` to preview.
- R12. Custom packs in YAML with a strict schema; suppressions with reasons and expiry.
- R13. Exit codes: 0 pass, 1 policy or verification failure, 2 operational error.

### Planning (must)

- R14. Per-finding migration advice: action, targets (only with a known purpose), preconditions, steps,
  validation, interoperability, rollback, references, open questions.
- R15. A Markdown plan ordered by evidence: committed keys, broken, weak, key establishment, signatures,
  policy strength, investigate, appropriate.
- R16. Business context (data lifetime, migration time, a *user-supplied* quantum scenario) only changes
  the plan's scenario section, labelled as the user's.

### Verification (must)

- R17. `baseline`, `diff` and `verify` with stable fingerprints that survive line moves.
- R18. Verdicts per baseline finding: verified, resolved, open, still-vulnerable, inappropriate, weakened.
- R19. Regressions: new broken, weak or quantum-vulnerable production usage fails verification.

### Outputs (must)

- R20. Terminal report, JSON, CycloneDX 1.7 CBOM, SARIF 2.1.0, Markdown plan; CBOM and SARIF valid against
  the official schemas.
- R21. SARIF compatible with GitHub code scanning and with OpenFix for automated remediation.

### Agents (must)

- R22. A read-only MCP server over stdio: scan, explain, plan, export, verify, check an algorithm, list
  policies. Workspace confinement, untrusted-content instructions, no writes, no network.

### Distribution (must)

- R23. `npx pqcshift` with no runtime dependencies; Node 22.12 or later.
- R24. A GitHub Actions example; the SARIF upload path documented.

### Later (should)

- More languages (Rust, C#, C/C++, Kotlin), configuration files (OpenSSL, nginx, SSH), lockfiles, containers.
- An optional, separate AI step for purpose triage of `unknown` findings, whose output is re-verified by the
  engine.
- Organization-wide aggregation of CBOMs.

## Non-goals

- Scoring "quantum readiness".
- Predicting when a cryptographically relevant quantum computer will exist.
- Implementing cryptography, or recommending specific libraries beyond the standards.
- Probing live endpoints from the engine (network access breaks local-first determinism).
- Rewriting code. Remediation belongs to OpenFix; PQCShift verifies the result.

## Success measures

- Every production finding on the reviewed public repositories is correct or explicitly unresolved
  ([REAL-WORLD.md](REAL-WORLD.md)).
- 100% precision and recall on the annotated corpus, with every rule covered by positive and negative cases
  (regression measure, not an accuracy claim).
- A 500-file repository scans in about a second on one core.
- An agent can complete scan → change → verify through MCP without reading PQCShift's documentation.

## Family

PQCShift is part of a family with one stance, *models propose, code verifies*:
[CVErdict](https://github.com/markusweldon/cverdict) gives every CVE a verdict with receipts;
[OpenFix](https://github.com/markusweldon/openfix) turns scanner findings into verified fixes; PQCShift finds
every key that breaks on Q-Day, plans the migration and verifies it.
