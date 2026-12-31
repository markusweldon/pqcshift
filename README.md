<div align="center">

<img alt="PQCShift" src="docs/assets/logo-dark.svg" width="460">

**Find every key that breaks on Q-Day. Prove you've fixed it.**

Local-first cryptographic discovery and post-quantum migration for JavaScript, TypeScript, Python, Java and Go,
plus certificates, keys, OpenSSH configuration and nginx and Apache TLS configuration.

[![ci](https://github.com/markusweldon/pqcshift/actions/workflows/ci.yml/badge.svg)](https://github.com/markusweldon/pqcshift/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-c6f432?labelColor=0a0e16)](LICENSE)
[![CycloneDX 1.7 CBOM](https://img.shields.io/badge/CBOM-CycloneDX%201.7-7db2ff?labelColor=0a0e16)](docs/OUTPUTS.md#cyclonedx-17-cbom)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-7db2ff?labelColor=0a0e16)](docs/OUTPUTS.md#sarif-210)
[![MCP](https://img.shields.io/badge/MCP-read--only-bfa2ff?labelColor=0a0e16)](#use-it-from-an-ai-agent-mcp)
[![status: alpha](https://img.shields.io/badge/status-alpha-ffbe5c?labelColor=0a0e16)](docs/IMPLEMENTATION-PLAN.md)

[Quick start](#quick-start) · [What it finds](#what-it-finds) · [How it works](#how-it-works) · [Verify a migration](#verify-a-migration) · [Policies](#policies) · [MCP](#use-it-from-an-ai-agent-mcp) · [CI](#in-ci) · [Docs](#documentation)

</div>

---

PQCShift reads your code and finds every place it uses cryptography: the RSA key behind your JWTs,
the X25519 exchange in a Python service, the ECDH in a Java client, the MD5 in a Go handler, the TLS config pinned to
classical curves, the private key committed in 2019. For each one it says **what the code uses it for,
whether it is broken today, whether a quantum computer breaks it, what the standards say and when, and
what to move to**. Then, after you change the code, it **proves the migration happened**: the old usage is
gone or replaced by something appropriate for the same purpose, and nothing weaker crept in.

It runs on your machine. No account, no upload, no network, no model in the loop: every status comes
from a versioned algorithm registry and versioned policy packs, and every finding points at the line it
came from.

```console
$ npx pqcshift scan
◆ PQCShift 0.2.0  project  10 files · 39 ms · as of 2026-12-31

  12 cryptographic usages   8 quantum-vulnerable  ·  3 broken / 1 weak today  ·  0 post-quantum  ·  0 unresolved

FIX NOW: BROKEN OR WEAK TODAY (4)
  PQS-99ee1771  MD5 · integrity  broken  warning
    main.go:5  md5.Sum([]byte("x"))
    → SHA-256; SHA-384
  PQS-7ab1c434  MD5 · integrity  broken  warning
    src/tokens.ts:14  createHash('md5')
    → SHA-256; SHA-384
  …

MIGRATE TO POST-QUANTUM (6)
  PQS-06276103  ECDH · key establishment  quantum-vulnerable  warning
    src/Session.java:9  KeyAgreement.getInstance("ECDH")
    → X25519MLKEM768 (hybrid) where the protocol supports it; ML-KEM-768 (FIPS 203), NIST's recommended default
  PQS-3c9ac02c  RSA (PKCS1V15, SHA-256) · signatures / authentication  quantum-vulnerable  warning
    src/tokens.ts:7  jwt.sign({ sub }, privateKey, { algorithm: 'RS256', expiresIn: '15m' })
    → ML-DSA-65 (FIPS 204); ML-DSA-87 where CNSA 2.0 applies
  PQS-66756f51  X25519 (Curve25519) · key establishment  quantum-vulnerable  warning
    src/vault.py:7  x25519.X25519PrivateKey.generate()
    → X25519MLKEM768 (hybrid) where the protocol supports it; ML-KEM-768 (FIPS 203), NIST's recommended default
  …

INVESTIGATE: DECIDED AT RUNTIME OR PURPOSE UNKNOWN (1)
  PQS-00f25993  RSA (3072-bit) · unknown purpose  quantum-vulnerable  warning
    src/tokens.ts:4  generateKeyPairSync('rsa', { modulusLength: 3072 })
    ? RSA is quantum-vulnerable, but the source does not show whether it signs or establishes keys. No target is proposed until the purpose is known.

✓ 1 usage appropriate today: AES-GCM

Coverage  pem 2, manifest 3, go 1, java 1, typescript 2, python 1
Not analyzed  rust 1  (language not supported yet; not covered by this result)

Policy pqcshift-baseline, nist-transitions: 0 errors, 10 warnings, 1 note.
```

<sub>Output for the fixture project in <code>test/fixtures/project</code>; the full report is <a href="examples/scan.txt"><code>examples/scan.txt</code></a>.</sub>

## Why PQCShift

NIST finalized the post-quantum standards in 2024 (FIPS 203, 204, 205). On December 30, 2026 it
[accelerated the retirement of everything they replace](https://csrc.nist.gov/projects/crypto-transitions/timelines):

- **Now:** elliptic curves below 384 bits, including **P-256 and Ed25519**, are deprecated. NIST recommends
  moving off them now, and disallows them for signing and key exchange **after 2027**.
- **After 2028:** RSA, Diffie-Hellman, P-384 and larger curves are deprecated.
- **After 2032:** every quantum-vulnerable public-key algorithm is planned to be disallowed.

The same day, [ODNI, ONCD, NSA, CISA and NIST](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
told the private sector which algorithms to replace first: **DSA, old Diffie-Hellman groups and pairing-based
cryptography (such as BLS signatures) immediately**, then P-256 and Ed25519. US federal high-value systems must move key
establishment by December 31, 2030 and signatures by December 31, 2031. And data encrypted with RSA or ECDH
today can be recorded now and decrypted later.

Migration starts with an inventory, and the inventory is the hard part: cryptography hides behind
JWT libraries, config objects, helper functions, library defaults and key types decided at runtime. A
scanner that matches algorithm names in text is noisy and still misses `jwt.sign(claims, key)`, which
signs with HS256 because that is the library's default. PQCShift is built for the JavaScript, TypeScript,
Python, Java and Go most teams actually ship, and for the question that comes after the inventory: *did we
actually migrate?* ([How it compares](docs/COMPETITIVE-ANALYSIS.md).)

| | |
|---|---|
| **Real program analysis, not grep** | Babel and Lezer syntax trees with scopes, imports, aliases, destructuring, constant propagation and library defaults, in every supported language. A string in a comment is not a finding; a shadowed `createHash` is not a finding. |
| **Purpose-aware** | It knows a JWT signature from a key exchange from an ETag. ML-KEM is never offered for signatures, ML-DSA never for key establishment, and when the purpose is unknown it says so instead of guessing a target. |
| **Two separate questions** | *Broken today?* (MD5, SHA-1 signatures, DES, ECB, RSA-1024, TLS 1.0) and *broken by a quantum computer?* (RSA, ECDSA, ECDH, X25519, DH, BLS) are answered separately, so you fix today's problems first. |
| **Verification** | `pqcshift verify` compares against a baseline and rejects a migration that swapped RS256 for ES256 (still quantum-vulnerable), used a KEM where a signature was needed, or introduced something weaker. |
| **Standards with dates and sources** | Policy packs for NIST's December 30, 2026 schedule, OMB M-26-15, CNSA 2.0 and NSA's December 2026 advisory, each citing its source and how it was verified. Evaluate *as of* any date to see what 2028 looks like. |
| **Fits your pipeline** | CycloneDX 1.7 CBOM, SARIF 2.1.0 for GitHub code scanning and [OpenFix](https://github.com/markusweldon/openfix), Markdown migration plans, JSON. One file, no runtime dependencies. |
| **Agent-native** | A read-only MCP server lets Claude, Cursor, Copilot or any MCP client scan, explain, plan and verify, inside a workspace it cannot leave. |

## Quick start

Requires Node.js 22.12 or later. Nothing else: the package is a single file with no dependencies.

```sh
npx pqcshift scan                       # find, classify, evaluate policies
npx pqcshift plan -o PQC-PLAN.md        # the migration plan, as Markdown
npx pqcshift explain PQS-577e2e7b       # evidence, reasoning and steps for one finding
npx pqcshift export -f cbom -o cbom.json
```

Or install it: `npm install -g pqcshift`. Official releases carry npm provenance from this repository; the
project publishes nothing else under its name ([official packages](SECURITY.md#official-packages-and-sites)).

## What it finds

| Where | What |
|---|---|
| **JavaScript / TypeScript** | `node:crypto` (hashes, HMAC, ciphers, key pairs, sign/verify, RSA encryption, ECDH, DH, PBKDF2, scrypt, HKDF, ML-KEM/ML-DSA key types), Web Crypto (`crypto.subtle`), TLS options for `tls`, `https`, `http2`, `jsonwebtoken`, `jose`, `node-forge`, `crypto-js`, `tweetnacl`, `@noble/curves`, `@noble/post-quantum`, and pairings: `@noble/bls12-381`, `@chainsafe/bls`, `@chainsafe/blst`, `bls-eth-wasm`, `mcl-wasm`, `snarkjs` |
| **Python** | `hashlib`, `hmac`, `ssl`, `cryptography` (hazmat, Fernet, x509), PyCryptodome, PyJWT, python-jose, liboqs, and pairings: `py_ecc`, `blspy`, `chia_rs` |
| **Java** | JCA/JCE (`KeyPairGenerator`, `Signature`, `Cipher`, `KeyAgreement`, `KEM`, `MessageDigest`, `Mac`, `KeyGenerator`, `SecretKeyFactory`, `KeyFactory`, including ML-KEM and ML-DSA names), JSSE (`SSLContext`, enabled protocols, named groups, cipher suites, `jdk.tls.*` properties), Bouncy Castle lightweight API, Auth0 java-jwt, JJWT, and pairings: jblst, Milagro |
| **Go** | `crypto/*` (rsa, ecdsa, ecdh, ed25519, dsa, mlkem, hpke, aes with its cipher mode, des, rc4, hashes, hmac, hkdf, pbkdf2, x509, `tls.Config`), `golang.org/x/crypto` (curve25519, nacl, chacha20poly1305, KDFs, bcrypt), golang-jwt, `filippo.io/hpke`, Cloudflare CIRCL, and pairings: gnark, gnark-crypto, blst, herumi BLS, bn256, kyber |
| **Files** | PEM certificates (key type, size, signature algorithm), public keys, private keys (type and size only; contents never read or copied), OpenSSH keys |
| **OpenSSH** | `sshd_config`, `ssh_config` and their `.d/*.conf` drop-ins and templates (`KexAlgorithms`, `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `CASignatureAlgorithms`, `Ciphers`, `MACs`, `HostKey`), including the hybrid `mlkem768x25519-sha256`, `sntrup761x25519-sha512` and ML-DSA key types; `authorized_keys`, `known_hosts` and `.pub` keys (type and size only) |
| **nginx and Apache** | TLS settings for the server and for proxied upstream connections: `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_conf_command` (nginx); `SSLProtocol`, `SSLCipherSuite`, `SSLOpenSSLConfCmd`, `SSLProxy*` (Apache). Hybrid groups such as `X25519MLKEM768` are recognized; cipher strings follow OpenSSL's `!` exclusion rules |
| **Dependencies** | Crypto libraries declared in `package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `pom.xml` and Gradle build files |

Languages it does not analyze yet (Rust, C and C++, C#, Kotlin, PHP, Ruby, Swift and others) are **counted
and reported**, never silently skipped: a Rust file in the repository shows up as `Not analyzed  rust 1`, so
"no findings" never means "no coverage".
The full rule list is in [docs/RULES.md](docs/RULES.md).

## How it works

<img alt="How PQCShift works. 1 Discover: JavaScript, TypeScript, Python, Java and Go parsed into syntax trees, plus PEM certificates and keys, OpenSSH configuration and keys, nginx and Apache TLS configuration, and manifests; your code is never run. 2 Classify: algorithm, purpose, and separate quantum and classical status. 3 Evaluate: policy packs such as NIST's transition schedule, OMB M-26-15, CNSA 2.0, NSA PP-26-4956 or your own, as of a date. 4 Plan: broken today first, then key exchange, then signatures; unknown purpose gets questions, not a target. You, OpenFix or an agent change the code. 5 Verify: RSA to ML-DSA is verified; RSA to ECDSA is still vulnerable; a KEM where a signature was is inappropriate; new weak crypto elsewhere is a regression. Outputs: terminal, JSON, CycloneDX 1.7 CBOM, SARIF 2.1.0, Markdown plan, read-only MCP server." src="docs/assets/how-it-works-dark.svg" width="100%">

1. **Discover.** Walk the repository (respecting `.gitignore`, skipping symlinks, binaries and oversized files), parse each supported file into a syntax tree, and collect call sites of known cryptographic APIs. Values are resolved through constants, aliases, object spreads and library defaults; what cannot be resolved is marked `unresolved`, not guessed.
2. **Classify.** Each call becomes a finding with an algorithm, parameters, an operation and a **purpose** (authentication, key establishment, data encryption, integrity, key derivation, TLS, or unknown). The registry gives quantum status (vulnerable, hybrid, resistant, reduced, unknown) and classical status (broken, weak, acceptable, unknown) with a one-line reason each.
3. **Evaluate.** Policy packs assign levels (error, warning, note) by date. Test, example and vendored code is capped at note unless you say otherwise.
4. **Plan.** The migration engine picks an action from the facts: *fix now*, *migrate to post-quantum*, *enable hybrid*, *strengthen*, *investigate* or *retain*, with targets, preconditions, steps, interoperability notes, validation, rollback and references.
5. **Verify.** After the change, a rescan is compared with the baseline, finding by finding.

Everything is deterministic: the same code, registry and policies give the same findings and the same
fingerprints. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Verify a migration

```sh
pqcshift baseline create                       # writes .pqcshift/baseline.json
# ... change the code ...
pqcshift verify                                # compares with .pqcshift/baseline.json
```

```console
✗ NOT VERIFIED  1 of 2 targeted findings resolved or appropriately replaced; 1 open or rejected; 0 regressions.

  still-vulnerable PQS-577e2e7b  RSA (PKCS1V15, SHA-256) for signatures / authentication → ECDSA (P-256, SHA-256) for signatures / authentication  src/auth.ts:4
                   ECDSA (P-256, SHA-256) for signatures / authentication is still quantum-vulnerable.
  verified         PQS-dafe6bce  MD5 for integrity → SHA-256 for integrity  src/auth.ts:5
                   Replaced by SHA-256 for integrity, classically acceptable.
```

Each targeted finding gets one verdict:

| Verdict | Meaning |
|---|---|
| `verified` | Replaced in place by something appropriate for the same purpose |
| `resolved` | The usage is gone |
| `open` | Unchanged, or changed to something that still needs action |
| `still-vulnerable` | Replaced by another quantum-vulnerable algorithm |
| `inappropriate` | Wrong kind of primitive for the purpose, such as a KEM where a signature was |
| `weakened` | The replacement is classically broken or weaker |

New broken, weak or quantum-vulnerable usage in production code anywhere in the diff is a **regression**.
`verify` exits 1 unless every target is verified or resolved and there are no regressions, so it can gate a
pull request. `--target PQS-…` limits it to the findings a change meant to fix.

## Policies

| Pack | Default | Source | Says |
|---|:---:|---|---|
| `pqcshift-baseline` | ✓ | SP 800-131A, IETF RFCs | Broken crypto and committed private keys are errors; weak crypto is a warning |
| `nist-transitions` | ✓ | [NIST transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) (December 30, 2026), tested against NIST's data file | Curves below 384 bits (P-256, Ed25519): deprecated now, disallowed after 2027. RSA, DH and larger curves: deprecated after 2028, disallowance planned after 2032. SHA-1 and 112-bit hashes disallowed after 2030. DSA and pairing-based cryptography: replace now |
| `us-omb-m-26-15` | | NIST IR 8547, citing EO 14412 and OMB M-26-15 | Prioritized federal systems: key establishment by 2030-12-31, signatures by 2031-12-31 |
| `cnsa-2.0` | | NSA CNSA 2.0: algorithms confirmed against NSA PP-26-4956; dates from secondary sources (flagged as such) | ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, and anything else (ChaCha20, HMAC-SHA1, SHA-256, UMAC, SLH-DSA) flagged; exclusive use by 2033 for general software |
| `nsa-pp-26-4956` | | [NSA PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (December 2026), read from the PDF | Its inventory checks: DSA, curves other than P-384/P-521, EdDSA, DH groups below 3072 bits, RSA below 3072; TLS 1.3; ML-KEM-1024 hybrids (RFC 10024 `SecP384r1MLKEM1024`). No new dates |
| `nist-ir-8547` | | [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) (October 2026) | Superseded by `nist-transitions` (2030 and 2035 dates). Kept to reproduce older results |

```sh
pqcshift scan --as-of 2028-01-01                                  # what will fail in 2028?
pqcshift scan --policy cnsa-2.0 nsa-pp-26-4956                     # national security systems
pqcshift policy show nist-transitions
```

Configuration lives in `pqcshift.yaml` (`pqcshift init` writes a commented one): packs, failure threshold,
as-of date, exclusions, custom packs, and **suppressions that need a reason and can expire**:

```yaml
policies: [pqcshift-baseline, nist-transitions]
failOn: error
suppressions:
  - id: PQS-1a2b3c4d
    reason: "Partner API pins RS256; partner migrates in 2027"
    expires: "2027-06-30"
```

When a suppression expires the finding comes back and the scan says so. See [docs/POLICIES.md](docs/POLICIES.md).

## Use it from an AI agent (MCP)

```sh
claude mcp add pqcshift -- npx -y pqcshift mcp
```

Or add `{"mcpServers": {"pqcshift": {"command": "npx", "args": ["-y", "pqcshift", "mcp"]}}}` to your client's config.

| Tool | Does |
|---|---|
| `scan` | Findings with status, purpose, action and policy level; returns a `scan_id` |
| `explain_finding` | Evidence, classification and full migration plan for one finding |
| `migration_plan` | The Markdown plan |
| `export_report` | CycloneDX CBOM or SARIF |
| `verify_migration` | Rescan and compare with an earlier `scan_id`: verdicts and regressions |
| `check_algorithm` | "Is RS256 OK for signing?" before writing new code |
| `list_policies` | Packs, rules, dates and sources |

The server is **read-only**: it writes nothing, runs nothing, makes no network requests, and refuses paths
outside the directory it was started in (symlinks included). Code snippets in results are marked as
untrusted content for the model. An agent's workflow is *scan → explain → change the code → verify*,
and the instructions tell it not to claim a migration is done unless `verify_migration` passes.

## In CI

```yaml
- uses: actions/setup-node@v4
  with: { node-version: 22 }
- run: npx -y pqcshift scan --format sarif --output pqcshift.sarif --fail-on error
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with: { sarif_file: pqcshift.sarif, category: pqcshift }
```

SARIF results carry stable `partialFingerprints`, so GitHub tracks them across line moves. To fix findings
automatically, pass the same SARIF to [OpenFix](https://github.com/markusweldon/openfix): PQCShift finds and
plans, OpenFix writes the patch, and `pqcshift verify` confirms it.

Exit codes: `0` success, `1` policy failure or verification failed, `2` usage or operational error.

## Outputs

| Format | Command | For |
|---|---|---|
| Terminal | `pqcshift scan` | People |
| CycloneDX 1.7 CBOM | `pqcshift export -f cbom` | Inventories, Dependency-Track, auditors ([example](examples/cbom.json)) |
| SARIF 2.1.0 | `pqcshift export -f sarif` | GitHub code scanning, OpenFix ([example](examples/results.sarif)) |
| Markdown plan | `pqcshift plan` | Tickets, reviews, leadership ([example](examples/PQC-PLAN.md)) |
| JSON | `pqcshift scan -f json` | Baselines, scripts ([example](examples/scan.json)) |

Both CBOM and SARIF are validated against the official schemas in the test suite.

## What PQCShift does not do

- It does not run, import or install anything from the repository, and never sends code anywhere.
- It does not read private key material: a committed key is reported by type and size, then you rotate it.
- It does not score "quantum readiness". There is no single number that means anything here; there are findings, standards and dates.
- It does not predict when a quantum computer arrives. If you give it a planning scenario (`context.scenarioCrqcYear`), the plan uses it and labels it as yours.
- It does not see cryptography decided at runtime (configuration, KMS, the key type of a loaded key); those findings say `unresolved`. It does not scan Rust, C/C++, C# or Kotlin yet, nor binaries, containers or live TLS endpoints. See [Limitations](docs/ARCHITECTURE.md#limitations).

## Accuracy

Every detection rule has positive and negative cases in an annotated corpus, and `npm run bench`
reports precision and recall on it ([results](benchmarks/RESULTS.md)). That corpus is ours, so it catches
regressions rather than proving accuracy. Scans of public projects such as `panva/jose`, `pyjwt` and
`paramiko`, with every production finding checked by hand, are in [docs/REAL-WORLD.md](docs/REAL-WORLD.md).

## Documentation

| | |
|---|---|
| [PRD](docs/PRD.md) | Problem, users, scope, requirements |
| [Architecture](docs/ARCHITECTURE.md) | Pipeline, model, determinism, limitations |
| [Rules](docs/RULES.md) | Every detection rule and SARIF rule |
| [Policies](docs/POLICIES.md) | Packs, phases, custom packs, suppressions |
| [Outputs](docs/OUTPUTS.md) | CBOM, SARIF, JSON and plan formats |
| [Threat model](docs/THREAT-MODEL.md) | What PQCShift trusts and how it is hardened |
| [Competitive analysis](docs/COMPETITIVE-ANALYSIS.md) | How it compares with other PQC tools |
| [Implementation plan](docs/IMPLEMENTATION-PLAN.md) | Roadmap |
| [AGENTS.md](AGENTS.md) | For AI agents working on this repository |

## Part of a family

PQCShift is the third open-source tool in a set that shares one rule, **models propose, code verifies**:

- [**CVErdict**](https://github.com/markusweldon/cverdict): every CVE gets a verdict, with receipts.
- [**OpenFix**](https://github.com/markusweldon/openfix): scanner findings in, verified fixes out.
- **PQCShift**: every key that breaks on Q-Day, found, planned and verified.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). Vendored CycloneDX and SARIF schemas keep their own licenses; see [NOTICE](NOTICE).
