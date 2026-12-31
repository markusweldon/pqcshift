# Policies

A finding says *what* the cryptography is: algorithm, parameters, purpose, quantum and classical status.
A **policy pack** says *what that means for you*: a level (`error`, `warning`, `note` or `pass`) under a
named standard, as of a date. Findings never change between packs; only levels do.

```sh
pqcshift policy list                      # built-in packs, versions and sources
pqcshift policy show nist-transitions     # rules, levels, dates
pqcshift policy show policy/acme.yaml     # validate and show a custom pack
pqcshift policy check                     # evaluate policies only; exit 1 on failure (CI)
pqcshift scan --policy nist-transitions cnsa-2.0 --as-of 2028-01-01
```

## Built-in packs

Every pack records its source, whether that source was read directly (`primary`) or through summaries
(`secondary`), and the date it was retrieved. `pqcshift policy show <id>` prints all of it.

| Pack | Version | Default | Source | Verification |
|---|---|:---:|---|---|
| `pqcshift-baseline` | `2026.12` | ✓ | [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) and IETF deprecations | primary |
| `nist-transitions` | `2026-12-30` | ✓ | [NIST Cryptographic Algorithm Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), December 30, 2026 | primary, tested against NIST's data file |
| `us-omb-m-26-15` | `2026-10` | | NIST IR 8547 Executive Summary and §4.1.2, citing EO 14412 and OMB M-26-15 | primary (the memorandum itself was not read) |
| `cnsa-2.0` | `2026-12` | | [NSA CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF) and FAQ | algorithms **primary** (PP-26-4956 Appendix Table I); dates **secondary**: the CNSA 2.0 FAQ refused automated download |
| `nsa-pp-26-4956` | `2026-12-v1.0` | | [NSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), December 2026, actions 1–6 and Appendix | primary |
| `nist-ir-8547` | `2026-10-final` | | [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) (October 2026) | primary; superseded by `nist-transitions` |

### `pqcshift-baseline`: classical hygiene

Cryptography that is unsafe today, with or without a quantum computer.

| Rule | Level | Matches |
|---|---|---|
| `BASE-BROKEN` | error | Classically broken algorithms and modes (DES, 3DES, RC4, ECB, RSA and DH below 1024 bits, …) |
| `BASE-BROKEN-HASH` | warning | Collision-broken hashes (MD5, SHA-1). A warning, not an error, because checksums and cache keys are common: suppress a non-security use with that reason, or in Python pass `usedforsecurity=False` |
| `BASE-WEAK` | warning | Below current classical minimums (RSA-1024, P-192, PKCS#1 v1.5 encryption, signatures over SHA-1, …) |
| `BASE-PRIVATE-KEY` | error | A private key committed to the repository |
| `BASE-UNPINNED` | note | A signature or key-exchange algorithm decided at runtime |

### `nist-transitions`: the NIST schedule

On December 30, 2026 NIST [accelerated its transition schedule](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition)
and moved it to a [web page](https://csrc.nist.gov/projects/crypto-transitions/timelines) whose dates supersede SP 800-131A and IR 8547. The same day ODNI, ONCD, NSA,
CISA and NIST published a [joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
naming what to migrate first.

| Rule | Today | Deprecated after | Disallowed after |
|---|---|---|---|
| `NIST-EC-BELOW-384`: ECDSA and ECDH on P-224, P-256, secp256k1, brainpoolP256r1 | deprecated: warning | | 2027-12-31: **error** |
| `NIST-ED25519` | deprecated: warning | | 2027-12-31: **error** |
| `NIST-X25519`: X25519 or X448 without ML-KEM | warning | | 2027-12-31: **error** |
| `NIST-EC-384`: P-384, P-521, or a curve the source does not show | warning | 2028-12-31: warning | 2032-12-31 (planned): **error** |
| `NIST-ED448` | warning | 2028-12-31: warning | 2032-12-31 (planned): **error** |
| `NIST-RSA-DH`: RSA and Diffie-Hellman, 2048 bits or more | warning | 2028-12-31: warning | 2032-12-31 (planned): **error** |
| `NIST-TLS-GROUPS`: TLS pinned to classical groups | warning | 2028-12-31: warning | 2032-12-31 (planned): **error** |
| `NIST-SHA1`, `NIST-HASH-112`, `NIST-MAC-KDF-HASH`: SHA-1, SHA-224, SHA-512/224, SHA3-224, and HMAC, HKDF or PBKDF2 over them | deprecated: warning | | 2030-12-31: **error** |
| `NIST-BELOW-112`, `NIST-EC-BELOW-112`: RSA and DH below 2048 bits, P-192 | **error** | | already |
| `NIST-DSA` | **error** | | already |
| `NIST-PAIRING`: BLS signatures, pairings, Groth16 and PLONK proofs | **error** | | joint statement: mitigate immediately |
| `NIST-SHA1-SIGNATURE`: RSA, ECDSA or DSA over SHA-1 | **error** | | already |

- **Legacy use.** NIST lets you keep verifying signatures and decrypting data protected while an algorithm was
  still allowed. Calls that only verify or decrypt are therefore capped at a warning.
- **Hybrids are fine.** NIST allows a retired algorithm to stay as one input to a hybrid with ML-KEM, so
  X25519MLKEM768 and the other RFC 10024 groups are not flagged.
- **X25519 and X448** have no entry in NIST's table: NIST never approved them on their own. The joint statement
  names curves other than P-384 and P-521 for accelerated migration, so this pack gives them the date for curves
  below 384 bits. That is our reading, and the rule's message says so.
- **Pairing-based cryptography** has no entry in NIST's table. The joint statement ranks it, with DSA and the old
  Diffie-Hellman groups, among the most vulnerable, to be mitigated immediately, so it is an error today.
  Verifying is an error too: a verifier that accepts a forged signature or proof is the exposure.
- **Not checked:** Diffie-Hellman with FIPS 186-type parameters (disallowed), RSA key transport outside
  SP 800-56B (PKCS#1 v1.5 encryption is a baseline warning), and HMAC key strength.

`test/nist-transitions.test.ts` evaluates the pack against the data file NIST publishes, on both sides of every
date.

### `nist-ir-8547`: the October 2026 dates (superseded)

Kept so older configurations and results can be reproduced. A scan that uses it says it is superseded; put
`nist-transitions` in `policies` instead.

| Rule | Before | Deprecated after | Disallowed after |
|---|---|---|---|
| `IR8547-QV-SIGNATURE`: quantum-vulnerable signatures (Table 2) | warning | 2030-12-31: warning | 2035-12-31: **error** |
| `IR8547-QV-KEY-ESTABLISHMENT`: quantum-vulnerable key establishment (Table 4) | warning | 2030-12-31: warning | 2035-12-31: **error** |
| `IR8547-QV-UNKNOWN-PURPOSE`: a quantum-vulnerable key whose purpose the source does not show | warning | 2030-12-31: warning | 2035-12-31: **error** |
| `IR8547-SHA1`: SHA-1 for any use (Table 8, note 4) | warning | | 2030-12-31: **error** |
| `IR8547-SYM-112`: 112-bit symmetric strength (§4.1.3) | warning | | 2029-12-31: **error** |

Deprecated means "allowed, with risk accepted", so it stays a warning. IR 8547 also notes that
application guidance may require earlier migration for key establishment because recorded traffic can be
decrypted later; the migration plan ranks key establishment ahead of signatures for that reason, and within each
of those groups puts the earliest deadline first.

### `us-omb-m-26-15`: prioritized US federal systems (opt in)

For high value assets, high impact systems and systems with highly sensitive data only.

| Rule | Before | Error after |
|---|---|---|
| `M2615-KEY-ESTABLISHMENT` | warning | 2030-12-31 |
| `M2615-SIGNATURE` | warning | 2031-12-31 |

### `cnsa-2.0`: US National Security Systems (opt in)

| Rule | Level | Matches |
|---|---|---|
| `CNSA-QV` | warning; **error** after 2032-12-31 | Any quantum-vulnerable public-key algorithm |
| `CNSA-AES` | warning | AES below 256 bits |
| `CNSA-CIPHER` | warning | Any symmetric cipher other than AES (ChaCha20-Poly1305, 3DES, Camellia, …) |
| `CNSA-HASH` | warning | Any hash other than SHA-384, SHA-512, SHA3-384 or SHA3-512, unless marked non-security |
| `CNSA-SHA3` | note | SHA3-384 and SHA3-512: allowed for internal hardware functions only (boot-up integrity checks) |
| `CNSA-HMAC-HASH` | warning | HMAC over a hash other than SHA-384 or SHA-512 |
| `CNSA-MAC` | warning | A MAC other than HMAC (UMAC, …) |
| `CNSA-KDF-HASH` | warning | HKDF or PBKDF2 over a hash other than SHA-384 or SHA-512 |
| `CNSA-KDF` | note | scrypt, bcrypt, Argon2: not in CNSA 2.0 |
| `CNSA-SLH-DSA` | warning | SLH-DSA (CNSA 2.0 lists ML-DSA-87, and LMS or XMSS for firmware signing) |
| `CNSA-PQ-PARAMS` | warning | ML-KEM below 1024, ML-DSA below 87, including hybrids built on them |
| `CNSA-NON-NIST-KEM` | warning | `sntrup761x25519` (OpenSSH), which is not a NIST standard |

The algorithm rules follow the CNSA 2.0 table from CNSS Policy 15 (March 2025) as reproduced in NSA
PP-26-4956, Appendix Table I. A hash, MAC or key-derivation hash the source does not show is not judged.

The pack uses CNSA 2.0's 2033 "exclusively use" date for browsers, servers and cloud services. Software
and firmware signing and networking equipment have 2030 dates: evaluate with `--as-of` accordingly.

### `nsa-pp-26-4956`: NSA immediate actions, December 2026 (opt in)

The advisory lists six actions for national security systems, the Department of War and the Defense
Industrial Base, ordered "to emphasize quick wins with the broadest reach first". It sets no new dates and
changes no CNSA 2.0 algorithm. This pack turns the parts that can be read from code and configuration into
rules; use it with `cnsa-2.0`, which carries the algorithm table and dates.

| Rule | Level | Matches | Advisory |
|---|---|---|---|
| `NSA-DSA` | warning | DSA | Action 1 |
| `NSA-PAIRING` | warning | BLS signatures, pairings and proofs built on them | Action 1 |
| `NSA-CURVE` | warning | ECDH or ECDSA on a known curve other than P-384 or P-521 | Action 1 |
| `NSA-X25519` | warning | X25519, X448 | Action 1 (ECDH on other curves) |
| `NSA-EDDSA` | warning | Ed25519, Ed448 | Action 1 |
| `NSA-DH-GROUP` | warning | Diffie-Hellman below 3072 bits | Actions 1–2, Appendix Table II |
| `NSA-RSA-3072` | warning | RSA below 3072 bits | Action 3 (RSA-3072 or P-384 roots), Appendix Table II |
| `NSA-TLS-1.3` | note | A minimum TLS version below 1.3 | Action 2 |
| `NSA-TLS-OLD` | warning | A minimum TLS version below 1.2 | Actions 2 and 6 |
| `NSA-HYBRID-1024` | note | X25519MLKEM768 or SecP256r1MLKEM768 | Action 2 (RFC 10024) with Appendix Table I (ML-KEM-1024) |
| `NSA-QV` | note | Any other quantum-vulnerable public-key algorithm, including the CNSA 1.0 interim choices (P-384, RSA-3072) | Actions 3–6 |

What the pack does not check, because a scan of source cannot see it: which systems are internet-facing,
mission critical or hold long-lived data (action 1), vendor update status (action 5), and isolation and
live-traffic detection (action 6). The advisory does not discuss any new attack on the algorithms it approves.

## Dates and `--as-of`

Phased rules pick their level from the **as-of date**, which defaults to today (UTC). A level changes on
the day *after* the date in the rule, so `disallowedAfter: 2027-12-31` makes a finding an error from
2028-01-01. To see what a deadline will do to your codebase before it arrives:

```sh
pqcshift scan --as-of 2028-01-01 --fail-on error
```

The as-of date and pack versions are recorded in every output (JSON `asOf` and `policies`, CBOM metadata
properties, SARIF run properties), so a result can be reproduced later.

## Test, example and vendored code

Paths are classified as `production`, `test`, `example` or `vendored` (see [ARCHITECTURE.md](ARCHITECTURE.md)).
`testCode` decides what policies do with the rest:

| `testCode` | Effect |
|---|---|
| `note` (default) | Levels are capped at `note`: visible, never failing the build |
| `same` | Treated like production code |
| `ignore` | Policies are not evaluated (the finding stays in the inventory) |

## Configuration

`pqcshift.yaml` (or `.pqcshift.yaml`) in the scanned directory, or `--config <file>`. `pqcshift init` writes a
commented one. Every key is optional; unknown keys are rejected so a typo fails instead of silently doing
nothing.

```yaml
policies: [pqcshift-baseline, nist-transitions]   # built-in packs, in order
customPolicies: [policy/acme.yaml]           # paths relative to this file
failOn: error                                # error | warning | note | none
asOf: "2031-01-01"                           # default: today
testCode: note                               # note | same | ignore
exclude: ["legacy/**", "*.min.js"]           # gitignore syntax, on top of .gitignore
maxFileKiB: 1024
suppressions:
  - id: PQS-1a2b3c4d
    reason: "Partner API pins RS256; partner migrates in 2027"
    expires: "2027-06-30"
context:                                     # optional; only used in the plan's scenario section
  dataSensitivity: confidential              # public | internal | confidential | restricted
  confidentialityLifetimeYears: 10
  exposure: internet                         # internet | internal | offline
  migrationYears: 4
  scenarioCrqcYear: 2035
```

Command-line flags override the file: `--policy`, `--as-of`, `--test-code`, `--exclude`, `--max-file-kib`,
`--fail-on`.

## Suppressions

A suppression accepts a finding on the record. It needs a `reason` and at least one selector; every
selector given must match:

| Selector | Matches |
|---|---|
| `id` | The display id, `PQS-1a2b3c4d` |
| `fingerprint` | The full fingerprint or a prefix of it |
| `rule` | A detection rule id, such as `node.crypto.hash` |
| `path` | A gitignore-style pattern, such as `scripts/**` |
| `algorithm` | An algorithm name, such as `MD5` |

Suppressed findings stay in every output (SARIF `suppressions` with status `accepted` and the reason; JSON
`suppressed`) but do not count toward `--fail-on`. When `expires` is earlier than the as-of date, the
suppression stops applying, the finding is back, and the scan prints
`Suppression expired on … and no longer applies: <reason>` on stderr.

Ids and fingerprints follow the code: if the line at the site changes, the suppression no longer matches,
which is intended. Use `path` with `algorithm` for a broader, deliberate decision.

## Custom packs

A pack is YAML validated against a strict schema (`src/policy/types.ts`). `pqcshift policy show <file>.yaml`
validates one and prints it; list it under `customPolicies` to use it. With `policies: []`, only your
custom packs apply.

```yaml
id: acme-crypto
version: "2027.1"
title: ACME cryptography standard
description: Internal standard CS-12.
scope: All ACME production services.
source:
  title: ACME CS-12 v3
  url: https://intranet.example.com/cs-12
  verification: primary      # primary | secondary | none
  retrieved: "2027-01-15"
rules:
  - id: ACME-NO-RSA-ENC
    title: No RSA encryption
    match: { algorithm: [RSA], purpose: [data-encryption, key-establishment] }
    level: error
    message: RSA encryption is not allowed by CS-12 §4. Use ML-KEM-768 hybrid.
  - id: ACME-QV-SIGN
    title: Quantum-vulnerable signatures
    match: { quantum: [vulnerable], purpose: [authentication] }
    phases:
      deprecatedAfter: "2028-12-31"
      disallowedAfter: "2030-12-31"
      levels: { before: note, deprecated: warning, disallowed: error }
    message: CS-12 retires classical signatures by 2031.
```

A rule needs `level` or `phases`. Every `match` field narrows the match; all given fields must hold:

| Field | Values |
|---|---|
| `quantum` | `vulnerable`, `resistant`, `reduced`, `hybrid`, `unknown` |
| `classical` | `broken`, `weak`, `acceptable`, `unknown` |
| `purpose`, `notPurpose` | `authentication`, `key-establishment`, `data-encryption`, `integrity`, `password-storage`, `key-derivation`, `transport-security`, `non-security`, `unknown` |
| `primitive`, `notPrimitive` | CycloneDX primitives: `signature`, `kem`, `key-agree`, `pke`, `ae`, `block-cipher`, `stream-cipher`, `hash`, `xof`, `mac`, `kdf`, `drbg`, `key-wrap`, `combiner`, `other`, `unknown` |
| `algorithm` | Algorithm names as they appear in findings (`RSA`, `ECDSA`, `AES`, `ML-KEM`, …) |
| `ruleId` | Detection rule ids from [RULES.md](RULES.md) |
| `parameterSet` | `ML-KEM-768`, `ML-DSA-65`, … |
| `hash` | The hash parameter of a signature or MAC (`SHA-1`, `SHA-256`, …) |
| `keySizeBelow` | Key size in bits |
| `unresolved` | `true` for findings whose algorithm is not visible in the source |
| `scope` | `production`, `test`, `example`, `vendored` |

Packs are data only: no expressions, no code, no network. A pack cannot change a finding's facts.
