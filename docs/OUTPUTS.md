# Outputs

Every output is rendered from the same scan result, so they always agree. Examples generated from the test
fixture project live in [`examples/`](../examples) and are regenerated with `npm run examples`.

| Format | Command | Example |
|---|---|---|
| Terminal | `pqcshift scan` | [scan.txt](../examples/scan.txt) |
| JSON | `pqcshift scan -f json` | [scan.json](../examples/scan.json) |
| CycloneDX 1.7 CBOM | `pqcshift export -f cbom` | [cbom.json](../examples/cbom.json) |
| SARIF 2.1.0 | `pqcshift export -f sarif` | [results.sarif](../examples/results.sarif) |
| Markdown plan | `pqcshift plan` | [PQC-PLAN.md](../examples/PQC-PLAN.md) |

`-o <file>` writes to a file instead of stdout. Nothing in any output contains an absolute path from the
scanning machine, private-key material, or anything PQCShift did not read from the repository.

## JSON scan

`format: "pqcshift/scan/v1"`. This is the canonical result: `baseline`, `diff`, `verify` and `explain` read
it, and every other format is derived from it.

| Field | Contents |
|---|---|
| `tool`, `target`, `startedAt`, `durationMs` | PQCShift version; the scanned directory's **name** only |
| `asOf`, `policies` | The date phased policies were evaluated at, and each pack's id and version |
| `context` | Planning inputs from `pqcshift.yaml`, if any |
| `findings[]` | One per usage; see below |
| `libraries[]` | Cryptographic libraries declared in manifests, with the manifest path and version range |
| `coverage` | Files per language, unsupported languages, skipped files with reasons, parse errors, each detector's id, version and modelled libraries, and the scan's limitations |
| `summary` | Counts by quantum status, classical status, action, policy level and algorithm; suppressed count |

A finding:

| Field | Example | Meaning |
|---|---|---|
| `id` | `PQS-1a2b3c4d` | Display id; first 32 bits of the fingerprint |
| `fingerprint` | 64 hex chars | Stable across line moves; see [ARCHITECTURE.md](ARCHITECTURE.md#fingerprints) |
| `ruleId`, `ruleVersion` | `node.crypto.sign`, `1` | The detection rule ([RULES.md](RULES.md)) |
| `location` | `{ path, line, column, endLine, endColumn }` | Repository-relative, forward slashes, 1-based |
| `snippet`, `api`, `library` | `createSign('RSA-SHA256')` | The call as written and the API it resolves to |
| `algorithmRaw`, `algorithm` | `RS256`, `RSA` | As written, and the registry name (absent when unresolved) |
| `params` | `{ keySize: 2048, padding: "pkcs1v15", hash: "SHA-256" }` | Only what the source establishes |
| `operation`, `purpose`, `primitive` | `sign`, `authentication`, `signature` | |
| `resolution`, `confidence` | `resolved`, `high` | How the algorithm was established |
| `quantum`, `quantumReason` | `vulnerable`, "Shor's algorithm…" | `vulnerable`, `resistant`, `reduced` (Grover), `hybrid`, `unknown` |
| `classical`, `classicalReason` | `acceptable`, "about 112 bits" | `broken`, `weak`, `acceptable`, `unknown` |
| `classicalSecurityBits`, `nistQuantumLevel` | `112`, `0` | SP 800-57 equivalence; NIST PQC category (0 for vulnerable) |
| `scope` | `production` | `production`, `test`, `example`, `vendored` |
| `migration` | `{ action, summary, targets, preconditions, steps, validation, interoperability, rollback, references, openQuestions, expertReview }` | The purpose-aware plan |
| `policy[]` | `{ pack, packVersion, rule, level, message, deprecatedAfter, disallowedAfter }` | One entry per matching policy rule |
| `notes[]` | | Anything the reader should know, such as a hybrid half or an expired certificate |
| `certificate` | `{ subject, issuer, serialNumber, notValidBefore, notValidAfter, sha256, selfSigned }` | For X.509 certificates only |
| `suppressed` | `{ reason, expires }` | When a suppression matched |

## CycloneDX 1.7 CBOM

A [CycloneDX 1.7](https://cyclonedx.org/docs/1.7/json/) cryptography bill of materials, validated against
the official schema (vendored in [`schemas/vendor`](../schemas/vendor)) in the test suite.

- **Algorithm assets** (`assetType: algorithm`): one per distinct algorithm and parameter set, such as
  `RSA-2048-PKCS1V15-SHA-256`. `algorithmProperties` carries `primitive`, `algorithmFamily`,
  `parameterSetIdentifier`, `ellipticCurve`, `mode`, `padding`, `cryptoFunctions`,
  `classicalSecurityLevel` and `nistQuantumSecurityLevel`, plus the registry `oid`, but **only the
  properties the scan established**. Every usage is an entry in `evidence.occurrences` with file, line,
  column, API and snippet.
- **Protocol assets** (`assetType: protocol`): TLS configuration, with the minimum version when set.
- **Certificate assets** (`assetType: certificate`): subject, issuer, serial number, validity, `X.509`
  format, SHA-256 fingerprint, and a `relatedCryptographicAssets` link to the algorithm asset of its key
  and signature.
- **Library components**: cryptographic libraries from code and manifests, with a `purl` for npm and PyPI
  packages and the declared version only when it is exact. `dependencies[].provides` links each library to
  the assets it provides; the application `dependsOn` every library.
- **Properties**: each asset has `pqcshift:quantum-status`, `pqcshift:classical-status`, `pqcshift:purpose`,
  `pqcshift:migration-action` and `pqcshift:finding-ids`; metadata has `pqcshift:as-of` and
  `pqcshift:policies`.
- **Serial number**: derived from the scan content, so the same scan produces the same CBOM byte for byte.

Load it into anything that reads CycloneDX, such as OWASP Dependency-Track, or keep it as an audit record
next to the release it describes.

## SARIF 2.1.0

A [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) log, validated against the
official schema in the test suite, for GitHub code scanning, other SARIF viewers, and
[OpenFix](https://github.com/markusweldon/openfix).

- **Which findings**: those whose worst policy level is `error`, `warning` or `note`. Findings every policy
  passes (such as AES-256-GCM) are in the CBOM and JSON, not in SARIF, because there is nothing to act on.
- **Rules**: ten stable rule ids under `pqcshift/`, listed only if used:

  | Rule | When |
  |---|---|
  | `pqcshift/committed-private-key` | A private key in the repository |
  | `pqcshift/broken-crypto` | Classically broken (MD5, SHA-1, DES, RC4, ECB, …) |
  | `pqcshift/weak-crypto` | Below classical minimums |
  | `pqcshift/quantum-vulnerable-signature` | RSA, ECDSA, EdDSA, DSA, BLS used to sign or verify |
  | `pqcshift/quantum-vulnerable-key-establishment` | RSA, DH, ECDH, X25519 used to agree on or transport keys |
  | `pqcshift/quantum-vulnerable-unknown-purpose` | A quantum-vulnerable key whose use the source does not show |
  | `pqcshift/unresolved-algorithm` | Algorithm decided at runtime |
  | `pqcshift/tls-classical-key-exchange` | TLS groups pinned to classical curves |
  | `pqcshift/tls-runtime-key-exchange` | TLS relying on the runtime's default groups |
  | `pqcshift/policy-strength` | Adequate in general, below what an enabled pack requires |

- **Level**: the worst policy level, so `--as-of` and pack choice change levels, never results.
- **Message**: what was found and for which purpose, then the migration summary.
- **Fingerprints**: `partialFingerprints["pqcshiftFingerprint/v1"]`, so code scanning tracks a result across
  line moves.
- **Suppressions**: suppressed findings carry `suppressions: [{ kind: "external", status: "accepted",
  justification }]`.
- **Properties**: `pqcshift/id`, `pqcshift/detection-rule`, `pqcshift/algorithm`, `pqcshift/purpose`,
  `pqcshift/quantum`, `pqcshift/classical`, `pqcshift/action`, `pqcshift/confidence`, `pqcshift/scope`,
  `pqcshift/policy` (`pack:rule:level`), `pqcshift/targets`; tags include `post-quantum` for
  quantum-vulnerable results. Run properties record the as-of date and packs.
- **Paths**: relative to `%SRCROOT%`.

## Markdown migration plan

`pqcshift plan` writes a plan a team can turn into tickets. Findings are ordered by evidence, not by a score:

1. **Committed private keys**: rotate.
2. **Broken today**, then **weak today**: fix regardless of quantum timelines.
3. **Key establishment and encryption**: first among quantum-vulnerable uses, because recorded traffic can
   be decrypted later (harvest now, decrypt later).
4. **Signatures and authentication**.
5. **Below policy strength** (for example AES-128 under CNSA 2.0).
6. **Needs investigation**: unresolved algorithm or purpose; the plan says what to find out, and gives no
   target.
7. **Appropriate today**: listed in one table.

Each item has the evidence (file, line, snippet), the classification and why, candidate targets (only when
the purpose is known), preconditions, steps, validation, interoperability notes, rollback and references.
Then come the cryptographic dependencies, coverage and limitations.

If `pqcshift.yaml` supplies all three planning inputs (`confidentialityLifetimeYears`, `migrationYears`,
`scenarioCrqcYear`), the plan adds a Mosca's inequality section, labelled as *your* scenario. PQCShift never
supplies a quantum-computer date of its own.

## Terminal

Colour follows the family palette: red for broken or quantum-vulnerable, lime for adequate, amber for
decisions, blue for ids. `NO_COLOR` and `--no-color` turn it off; `FORCE_COLOR` turns it on in pipes.
`--verbose` shows every migration target.
