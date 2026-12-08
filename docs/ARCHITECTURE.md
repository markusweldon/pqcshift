# Architecture

PQCShift is a pipeline of pure functions over one canonical model (`src/core/model.ts`). Detectors
produce **Observations**, the classifier turns them into **Findings**, policy packs add levels, and
exporters, the migration plan, the CLI and the MCP server only read Findings. Nothing in the pipeline
talks to the network, and nothing executes code from the scanned repository.

```
            ┌──────────── src/discovery ────────────┐
 directory ─┤ walk: .gitignore, excludes, size cap, ├─ files + coverage
            │ symlinks skipped, binary sniffing     │   (unsupported languages counted)
            └───────────────────────────────────────┘
                              │
            ┌──────────── src/detectors ────────────┐
            │ js/frontend.ts      Babel AST         │
            │ python/frontend.ts  Lezer tree        │
            │ java/frontend.ts    Lezer tree        │──► CallSite (api, args, kwargs, span)
            │ go/frontend.ts      Lezer tree        │
            │ pem/pem.ts          DER / OpenSSH     │
            │ ssh/ssh.ts          sshd/ssh_config,  │
            │                     authorized_keys   │
            │ webserver/          nginx, Apache TLS │
            │ manifest/  npm, PyPI, Go, Maven       │──► LibraryAsset
            └───────────────────────────────────────┘
                              │ rule table: api → handle(CallSite) → Draft[]
            ┌──────────── src/rules ────────────────┐
            │ js.ts, python.ts, java.ts, go.ts      │──► Observation
            │ tls.ts, helpers.ts                    │
            │ src/registry/normalize.ts (names)     │    algorithm, params, operation, purpose,
            └───────────────────────────────────────┘    resolution, confidence, notes
                              │
            ┌──────────── src/core ─────────────────┐
            │ classify.ts  registry → quantum,      │
            │              classical, reasons       │──► Finding (+ fingerprint, id, scope)
            │ src/migration/advise.ts → action      │
            │ src/policy/engine.ts → levels by date │
            └───────────────────────────────────────┘
                              │
     ┌──────────┬─────────────┼──────────────┬───────────────┐
  text (cli)  JSON scan   CycloneDX CBOM   SARIF 2.1.0   Markdown plan
                              │
                    src/baseline/compare.ts: diff, judge, verify
```

## Language front-ends

Every front-end answers one question: *which known cryptographic API does this call reach, and with which
arguments?* They produce the same intermediate representation (`src/detectors/ir.ts`), so rules are
language-neutral tables keyed by a canonical API name such as `crypto.createHash` or
`cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key`.

**JavaScript and TypeScript** (`@babel/parser`, with TypeScript and JSX plugins; retried without JSX for
`<T>x` casts):

- Lexical scopes with hoisting. A binding is an API reference (`import { createHash } from 'node:crypto'`,
  `const c = require('crypto')`, `const { subtle } = globalThis.crypto`), a constant value, a member of
  either, or opaque. A parameter or local that shadows an import is opaque, so it is never reported.
- Module names are normalized (`node:crypto` and `crypto`, `crypto-js/md5`, `@noble/curves/nist`).
- Values are evaluated with bounded constant propagation: string and number literals, template literals,
  `+` concatenation, object literals with spreads (later keys win), arrays, `as`/`satisfies`/`!`
  wrappers. Anything else is `unknown` with its source text.
- Builder chains are followed for fluent APIs (`new SignJWT(...).setProtectedHeader({ alg })`).
- Calls inside `describe`/`it`/`test` blocks are marked as test code.

**Python** (`@lezer/python`, which recovers from syntax errors):

- Two passes: collect bindings (imports, aliases, assignments, class and function scopes), then report.
- A name assigned more than once in a scope, and every function parameter, is opaque: PQCShift does not
  guess which assignment reaches a call.
- Factory calls give typed instances (`k = rsa.generate_private_key(...)`, then `k.sign(...)`). On an
  untyped receiver, a small set of method names (`.sign`, `.encrypt`, `.exchange`) is matched at
  medium confidence when an argument names the algorithm (`ec.ECDSA(...)`, `padding.OAEP(...)`).
- Calls whose result is only used for its size (`sha1().digest_size`) are not usages.
- `test_*` functions, `Test*` classes, `conftest.py` and test directories mark test code.

**Java** (`@lezer/java`):

- Single-type, on-demand (`import java.security.*`) and static imports; `java.lang` is implicit. A simple
  name from an on-demand import resolves only to a class some rule knows, so an unrelated `Signature`
  class is never mistaken for `java.security.Signature`. Fully qualified calls (`javax.crypto.Cipher.getInstance`)
  resolve directly.
- Fields and locals assigned once are followed (`static final String ALG = "RSA"`, string concatenation,
  integer arithmetic). A name assigned again anywhere in the file, and every parameter, is opaque.
- JCA chooses the algorithm with a string, so most rules read strings: `"SHA256withRSA"`,
  `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`, `"PBKDF2WithHmacSHA256"`. Provider defaults are stated:
  `Cipher.getInstance("AES")` is ECB in SunJCE, and the finding says so.
- Follow-up calls on the object a `getInstance` returned are folded into that one finding:
  `initialize(2048)` or `initialize(new ECGenParameterSpec(...))` gives the key size or curve,
  `init(Cipher.WRAP_MODE, ...)` turns RSA encryption into key transport, `initVerify` makes a signature a
  verification.
- A constructor passed straight into a reported one is part of it: `new OAEPEncoding(new RSAEngine())`
  and `new GCMBlockCipher(new AESEngine())` are one finding each.
- On a receiver whose type is not known, a few distinctive methods are matched at medium confidence
  (`setNamedGroups`, `setEnabledProtocols`, `setEnabledCipherSuites`, JJWT `signWith` with an algorithm).
- Methods annotated `@Test` (JUnit 4 and 5) and classes named `*Test`, `*Tests`, `*IT` or `Test*` mark
  test code.

**Go** (`@lezer/go`):

- Imports are resolved by path, with aliases; the default package name drops a major-version element, and
  so does the API name (`github.com/golang-jwt/jwt/v5` is `github.com/golang-jwt/jwt`), so one rule
  covers every major version.
- Package-level and function-level `const`, `var` and `:=` bindings assigned once are followed; `a, err :=
  f()` binds `a` to the call. Parameters, range variables and reassigned names are opaque.
- Calls on values from a known call are named after it (`ecdh.P256().GenerateKey`,
  `curve := ecdh.X25519(); curve.GenerateKey(...)`).
- A block cipher and its mode are one finding: `cipher.NewGCM(block)` is folded into the
  `aes.NewCipher` that made `block`, and calling `block.Encrypt` directly is reported as ECB.
- Composite literals are read like calls: `&tls.Config{MinVersion: tls.VersionTLS10, CurvePreferences:
  ...}`, and so are later assignments to those fields.
- `Test*`, `Benchmark*` and `Fuzz*` functions and `_test.go` files mark test code.

**Files.** PEM blocks are decoded and parsed with Node's `X509Certificate` and `createPublicKey`, plus a
small DER reader for certificate signature OIDs and private-key headers (PKCS#8, PKCS#1, SEC1). OpenSSH
private keys are read only up to their public section. Private-key bytes never enter a finding.
Certificates also record subject, issuer, serial number, validity and SHA-256 fingerprint; whether one has
expired is judged against the scan's as-of date, never the clock.

**OpenSSH.** `sshd_config`, `ssh_config`, their `.d/*.conf` drop-ins and template variants (`.j2`, `.erb`,
`.tmpl` and similar) are read line by line. Each algorithm listed in `KexAlgorithms`, `HostKeyAlgorithms`,
`PubkeyAcceptedAlgorithms`, `HostbasedAcceptedAlgorithms`, `CASignatureAlgorithms`, `Ciphers` and `MACs`
is one finding; `HostKey` paths give the key type from the file name. A `-` prefix removes algorithms and
reports nothing; `+` and `^` lists are reported like plain lists. Wildcards are skipped, and a templated
value (`{{ }}`, `<% %>`, `${ }`) is reported as unresolved. A classical key exchange listed next to a
hybrid is noted as a fallback. `authorized_keys`, `known_hosts` and `.pub` files give each key's type and,
for RSA, its size; `@revoked` keys are skipped. Unset directives are not reported: OpenSSH's own defaults
depend on its version, which a configuration file does not record.

**nginx and Apache.** Any `*.conf` file (and its template variants), plus every file under
`sites-available/` or `sites-enabled/`, is read line by line; nginx statements are split at `;`, `{` and
`}`. Each TLS directive is one finding, built with the same `tlsDraft` as TLS settings in code:
protocol lists (Apache `all`, `+X` and `-X` are expanded), cipher strings, and key exchange groups
(`ssl_ecdh_curve`, `ssl_conf_command Groups|Curves|ECDHParameters`, `SSLOpenSSLConfCmd Groups|Curves|ECDHParameters`, plus `MinProtocol`,
`MaxProtocol`, `CipherString` and `Ciphersuites`). The `proxy_ssl_*`, `grpc_ssl_*`, `uwsgi_ssl_*` and
`SSLProxy*` variants are noted as upstream connections. A cipher string is weak when it enables RC4,
DES, MD5, NULL or EXPORT suites that no `!` entry excludes (OpenSSL's rule: `!X` removes X for good).
Values from variables (`$var`, `${VAR}`, templates) are unresolved. `include` is not followed and unset
directives are not reported: the server's defaults depend on its version and its OpenSSL.

## Resolution, confidence and purpose

Every finding records how its algorithm was established:

| Resolution | Example |
|---|---|
| `resolved` | `createHash('sha256')`, or a constant that flows into the call |
| `api-implied` | `hashlib.md5()`, `Ed25519PrivateKey.generate()` |
| `library-default` | `jwt.sign(claims, key)`: jsonwebtoken documents HS256 as the default |
| `unresolved` | `createHash(process.env.ALG)`, `crypto.sign(null, data, key)` (follows the key type) |

**Purpose** is set only when the API proves it: `createSign` signs, `diffieHellman` agrees on keys,
`publicEncrypt` encrypts. `generateKeyPairSync('rsa')` alone does not say whether the key will sign or
decrypt, so its purpose is `unknown`, and an unknown purpose never receives an automatic post-quantum
target. The migration engine then says what to find out instead.

## Classification

`src/registry/algorithms.ts` holds one entry per algorithm family with its CycloneDX primitive, quantum
status and reason, a function from parameters to classical status (SP 800-57 strength equivalences for
RSA and DH, curve sizes for EC, mode for block ciphers, iterations for PBKDF2), the NIST PQC security
category, and references. A few facts depend on purpose and are applied in `src/core/classify.ts`:
signatures over SHA-1 or MD5 are weak; RSA PKCS#1 v1.5 encryption is weak; TLS pinned to classical groups
is quantum-vulnerable.

Quantum and classical status are never combined into one score. A finding can be classically broken and
quantum-reduced (MD5), classically fine and quantum-vulnerable (X25519), or both bad (RSA-1024).

## Fingerprints

A finding's fingerprint is SHA-256 over the rule id, path, algorithm, operation, the whitespace-stripped
snippet, and an occurrence index for identical snippets in one file. It survives line moves and
reformatting, and changes when the code at the site changes. The display id `PQS-xxxxxxxx` is its first
32 bits. SARIF carries it as `partialFingerprints["pqcshiftFingerprint/v1"]`.

## Verification

`src/baseline/compare.ts` matches findings by fingerprint (unchanged), then by same file, compatible API
and within five lines (changed in place); the rest are resolved or introduced. `judge(before, after)`
decides whether a changed finding is an appropriate replacement *for the original purpose*, using only
registry facts. Introduced broken, weak or quantum-vulnerable usage in production code is a regression.

## Determinism

For the same input files, registry version and policy versions, a scan produces the same findings in the
same order with the same fingerprints; only `startedAt` and `durationMs` differ (a test checks this).
The CBOM serial number is derived from the scan, so the same scan gives the same CBOM.

## Browser-safe core

`src/detectors/code.ts`, `src/core/findings.ts`, `src/core/check.ts`, the registry, rules, policy engine
and exporters import no Node built-ins, so the website's in-browser demo runs the same engine.
The OpenSSH and web server detectors are browser-safe too. `src/detectors/index.ts` adds the PEM detector, which needs `node:crypto`.

## Packaging

`vite build` bundles the CLI and MCP server into `dist/pqcshift.mjs` with every dependency inlined and a
generated `THIRD-PARTY-LICENSES.txt`. The npm package therefore has no runtime dependencies: installing it
fetches and runs no other package.

## Limitations

These are reported, not hidden: each scan's `coverage.limitations` lists them, and unsupported files are
counted per language.

- **Runtime decisions.** Algorithms chosen from configuration, environment variables, a loaded key's
  type, or a KMS are `unresolved`.
- **Cross-module values.** Constants are followed within a file only; a value imported from another
  module is unknown.
- **Wrappers.** Cryptography reached through your own helper (`sign(data)` that calls `crypto.sign`
  inside) is reported at the inner call, not at every caller. Libraries that wrap others without being
  modelled (for example `jws`, used inside `jsonwebtoken`) are not followed.
- **Implementations.** Code that *implements* algorithms (for example `node-forge`'s own sources) is not
  usage of a cryptographic API and produces no findings.
- **Python simplifications.** Class-level names are visible to methods; a name assigned twice is unknown.
- **JavaScript.** Dynamic property access (`crypto[name]`), `eval`, and untyped wrappers are not followed.
- **Java.** Types are not inferred across methods: a `Signature` passed in as a parameter is matched only
  through the few distinctive method names above. Kotlin, Scala and Groovy are not analyzed.
- **Go.** Interface calls (`crypto.Signer.Sign`) and methods on values whose constructor is in another
  function are not followed.
- **Coverage.** Rust, C/C++, C#, Kotlin, Scala, Ruby, PHP and Swift are counted but not analyzed. Configuration files
  (nginx, OpenSSL, SSH), lockfiles, binaries, containers and live TLS endpoints are not scanned yet.
- **Dependencies.** Manifests (`package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `pom.xml`,
  Gradle) are inventoried; code inside `node_modules` or `site-packages` is not scanned, and a Go `vendor/`
  directory is scanned but marked vendored.
