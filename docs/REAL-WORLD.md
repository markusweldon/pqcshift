# Real-world scans

Public repositories scanned with PQCShift 0.1.0 (Node 22, one core, default policies) at the commits
shown: the JavaScript, TypeScript and Python repositories on 2026-12-03, the Go and Java repositories on
2026-12-04 (age again on 2026-12-05, after the test-helper fix below), and the OpenSSH, nginx and Apache
repositories on 2026-12-06. Reproduce with `git clone` at that
commit and `npx pqcshift scan`.

"Production" excludes test, example, fixture and vendored paths. Each production finding was reviewed by
hand against the source.

| Repository | Files analyzed | Time | Production findings | Quantum-vulnerable | Broken or weak | Unresolved | Test / example |
|---|---|---:|---:|---:|---:|---:|---:|
| [auth0/node-jsonwebtoken](https://github.com/auth0/node-jsonwebtoken/tree/b924272f2919) `b924272f2919` | javascript 46, pem 17 | 107 ms | 0 | 0 | 0 | 0 | 23 |
| [panva/jose](https://github.com/panva/jose/tree/2e6cbfb3559f) `2e6cbfb3559f` | javascript 17, typescript 126 | 322 ms | 26 | 2 | 0 | 10 | 65 |
| [jpadilla/pyjwt](https://github.com/jpadilla/pyjwt/tree/0d231bfe088f) `0d231bfe088f` | python 26, pem 9 | 143 ms | 8 | 6 | 0 | 1 | 37 |
| [mpdavis/python-jose](https://github.com/mpdavis/python-jose/tree/018b310ddb8b) `018b310ddb8b` | python 38 | 118 ms | 13 | 4 | 0 | 2 | 153 |
| [paramiko/paramiko](https://github.com/paramiko/paramiko/tree/0e9ccb91e0f9) `0e9ccb91e0f9` | python 70, pem 26 | 287 ms | 26 | 13 | 2 | 3 | 23 |
| [digitalbazaar/forge](https://github.com/digitalbazaar/forge/tree/da92fbd668dc) `da92fbd668dc` | javascript 125, python 1, pem 2 | 291 ms | 0 | 0 | 0 | 0 | 12 |
| [golang-jwt/jwt](https://github.com/golang-jwt/jwt/tree/fbcecfe98dc2) `fbcecfe98dc2` | go 49, pem 11, manifest 1 | 217 ms | 12 | 9 | 0 | 1 | 22 |
| [FiloSottile/age](https://github.com/FiloSottile/age/tree/27282b6f4fee) `27282b6f4fee` | go 48, manifest 1 | 303 ms | 42 | 13 | 0 | 0 | 17 |
| [auth0/java-jwt](https://github.com/auth0/java-jwt/tree/1a0366de1de0) `1a0366de1de0` | java 77, pem 15, manifest 2 | 229 ms | 5 | 0 | 0 | 5 | 234 |
| [apache/commons-codec](https://github.com/apache/commons-codec/tree/ae4d4f39a817) `ae4d4f39a817` | java 189, manifest 1 | 540 ms | 3 | 0 | 0 | 3 | 6 |
| [openssh/openssh-portable](https://github.com/openssh/openssh-portable/tree/6e19e3407f88) `6e19e3407f88` | pem 80, ssh 3 (C 427, C++ 24 not analyzed) | 34 ms | 0 | 0 | 0 | 0 | 96 |
| [dev-sec/ansible-collection-hardening](https://github.com/dev-sec/ansible-collection-hardening/tree/184fb414d836) `184fb414d836` | ssh 2, manifest 2 | 14 ms | 1 | 0 | 0 | 1 | 0 |
| [h5bp/server-configs-nginx](https://github.com/h5bp/server-configs-nginx/tree/73a91b4b2b74) `73a91b4b2b74` | webserver 38 | 15 ms | 6 | 2 | 0 | 0 | 0 |
| [h5bp/server-configs-apache](https://github.com/h5bp/server-configs-apache/tree/3937cc346fb9) `3937cc346fb9` | webserver 49, manifest 1 | 15 ms | 5 | 1 | 0 | 0 | 0 |
| [certbot/certbot](https://github.com/certbot/certbot/tree/20544631bbcb) `20544631bbcb` | python 366, webserver 270, pem 83, manifest 23 | 732 ms | 22 | 6 | 2 | 0 | 117 |

## What the review found

**No false positives in production code** in these fifteen repositories after the fixes below. Every
production finding is a real cryptographic call with the algorithm and purpose stated correctly or marked
unresolved.

Notable findings, all correct:

- **paramiko**: ECDH (NIST curves) and X25519 key exchange, ECDSA, RSA and Ed25519 host and user keys
  (quantum-vulnerable, as SSH is today); MD5 for key fingerprints (`pkey.py`) and SHA-1 for the `%C` config
  token (broken hashes used as identifiers); HMAC-SHA1 for hashed `known_hosts` entries (HMAC-SHA1 is still
  acceptable). Its new `mlkem768x25519-sha256` key exchange (`kex_mlkem.py`) is found as ML-KEM-768
  (quantum-resistant), and the X25519 calls in the same file carry a note that they may be the classical
  half of a hybrid, so they are not presented as a plain migration target.
- **jose / python-jose / pyjwt**: the JOSE algorithm implementations (RSA PKCS#1 v1.5 and PSS, ECDSA,
  RSA-OAEP, AES-GCM and AES-CBC-HMAC); `unresolved` where the algorithm comes from the token header or
  the key at runtime, which is correct for a library.
- **age**: X25519 recipients and the SSH recipients (RSA-OAEP, and X25519 derived from Ed25519 keys) are
  quantum-vulnerable. Its post-quantum recipients are found as hybrids and marked retain: X25519MLKEM768
  in `pq.go` and the P-256 + ML-KEM-768 tag recipient (`SecP256r1MLKEM768`) in `tag/tag.go`, both through
  `filippo.io/hpke`. The classical `hpke.DHKEM(ecdh.P256())` tag recipient is ECDH, marked migrate.
  ChaCha20-Poly1305, HKDF and scrypt are reported with reduced (Grover) quantum impact, which needs no
  change.
- **golang-jwt**: RSA PKCS#1 v1.5 and PSS, ECDSA and HMAC signing methods; key parsing in `rsa_utils.go` as
  RSA with purpose unknown; and `unresolved` for the `cmd/jwt` tool, where the signing method comes from a
  command-line flag.
- **openssh-portable**: its `sshd_config` and `ssh_config` list every option commented out, so they
  produce nothing (unset directives are not reported; see the limitations). All 96 findings are test keys
  under `regress/`: 34 ECDSA, 27 Ed25519, 26 RSA (21 of them 1024-bit, classically weak), one DSA, and the
  new hybrid ML-DSA key types `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384` (4 each, plain and
  certificate), which are marked hybrid and retain. One RSA line in `hostkeys/testdata/known_hosts`
  is a deliberately malformed key; its size is left unknown.
- **ansible-collection-hardening**: the `sshd_config` and `ssh_config` templates take every algorithm
  list from Ansible variables, so the only finding is `HostKey {{ key }}`, reported as unresolved. The
  variables in `defaults/main.yml` are not read.
- **h5bp server configs (nginx and Apache)**: TLS 1.2 and 1.3 only, ECDHE with AES or ChaCha20, so
  nothing is weak. The nginx policies pin key exchange to classical curves (`X25519:prime256v1:secp521r1:
  secp384r1`, and `X25519` alone in the strict policy), so both are marked enable-hybrid: no hybrid
  group can be negotiated until `X25519MLKEM768` is added. The strict Apache policy does the same with
  `SSLOpenSSLConfCmd ECDHParameters X25519`; the balanced one leaves groups to OpenSSL.
- **certbot**: the TLS option files its nginx and Apache plugins install (`tls_configs/`) allow TLS 1.2
  and 1.3 with ECDHE and DHE AEAD suites; the Apache file pins `Curves X25519:prime256v1:secp384r1`, marked
  enable-hybrid. The 34 TLS findings in its test data (old nginx and Apache configurations used for
  parser round trips) include SSLv2, SSLv3, TLS 1.0, RC4 and EXPORT suites, correctly weak and labelled
  test. In Python, key generation (`rsa.generate_private_key`, `ec.generate_private_key`) is RSA and EC
  with size and curve unresolved, because they come from configuration; signature checks are RSA PKCS#1
  v1.5 and ECDSA; and MD5 derives the account ID (`account.py`).
- **java-jwt, commons-codec**: every production finding is `unresolved`, because both libraries take the
  algorithm name as a parameter (`Signature.getInstance(algorithm)`, `MessageDigest.getInstance(algorithm)`).
  That is correct for a library. Applications that call `Algorithm.RSA256(...)` or
  `DigestUtils.sha1Hex(...)` are where the algorithm becomes visible.

**Improvements made from this review** (each now has a test):

1. `@noble/curves` and `@noble/post-quantum` calls were misread (an off-by-one in splitting the API name),
   so `p256.sign` showed as ECDH. Fixed; the annotated corpus now covers both packages.
2. `test-d/` (the tsd type-test convention) and `benchmarks/` were treated as production code. They are
   test code now; jose's production count fell from 68 to 26.
3. `jose.generateSecret('A128CBC-HS256')` did not resolve JWE content-encryption names. Fixed.
4. Python `hmac.HMAC(key, msg, sha1)` was missed (only `hmac.new` was modelled). Fixed.
5. `sha1().digest_size` (a size lookup, no hashing) was reported as a SHA-1 use. It no longer is.
6. OpenSSH private keys showed algorithm `unknown`. The type and size are now read from the key's public
   section, never the private section.
7. `crypto.subtle.unwrapKey` / `wrapKey` reported the unwrapped key's algorithm. They now report the
   wrapping algorithm (`AES-KW` in jose's `key_management.ts`) with purpose key-establishment.
8. ML-KEM and ML-DSA from `cryptography` (`mlkem.MLKEM768PrivateKey`, `mldsa.MLDSA65PrivateKey`, …) were
   not modelled. They are now, including the optional-import pattern
   `try: from … import mlkem` / `except ImportError: mlkem = None` that paramiko uses.
9. Classical X25519, X448 or ECDH in a file that also uses ML-KEM now carries a hybrid note.
10. Go: `_test.go` files and test-helper packages named `<pkg>test` (`httptest`, age's `tag/internal/tagtest`)
    were scanned as production. They are test code now.
11. Go: `cipher.NewGCM` and the other mode constructors are folded into the block cipher call, and a hash
    constructor passed to `rsa.EncryptOAEP` or `hmac.New` is a parameter of that call, not a separate
    finding.
12. Go: `len(pub) == hpke.MLKEM768P256().ID()` was missed because the Lezer Go grammar parses the right-hand
    side of `==` as a selector on the comparison. PQCShift now reads past it; this found the comparison on
    line 117 of age's `tag/tag.go`.
13. Java and Go: a Maven `test` scope or Gradle `testImplementation` dependency (java-jwt's Bouncy Castle) is
    labelled as such in the library inventory, as npm devDependencies already were.

14. OpenSSH's `regress/` directory was treated as production. `regress/` and `regression/` are test
    directories now.
15. Security-key certificates (`sk-ssh-ed25519-cert-v01@openssh.com`) were unresolved, and RSA
    certificates (`ssh-rsa-cert-v01@openssh.com`) had no key size because a nonce comes before the
    modulus. Both are read now.

16. A cipher string such as `EECDH+aRSA+RC4 … !RC4` was weak because RC4 appeared in it. OpenSSL's `!`
    removes a family for good, so it no longer is (certbot's `two-blocks-one-line-1693.conf`).
17. Directories named `<name>-test`, `<name>_tests` or `<name>-testdata` (certbot's
    `certbot-compatibility-test/`, `certbot_integration_tests/`, `nginx-roundtrip-testdata/`) are test code.
18. Debian site files named after a domain (`sites-enabled/migration.com`) were not read as
    configuration. Every file under `sites-available/` and `sites-enabled/` is now.
19. `SSLOpenSSLConfCmd ECDHParameters X25519` (h5bp's strict Apache policy) was not read as a key exchange
    setting. It is now, like `Groups` and `Curves`.

**Pairing-based cryptography (0.2.0).** Published packages, scanned on 2026-12-31. Each production finding was
checked against the source line and is a pairing or BLS call:

| Package | Production | Test / example |
|---|---:|---:|
| `github.com/consensys/gnark` v0.17.0 | 26 | 270 |
| `github.com/drand/kyber` v1.3.3 | 6 | 11 |
| `github.com/cloudflare/circl` v1.6.5 | 4 | 34 |
| `py_ecc` 8.0.0 | 4 | 24 |
| `@chainsafe/bls` 8.2.0 | 9 | 0 |

PQCShift reports calls to a pairing library, not the arithmetic inside one: `github.com/cloudflare/bn256`,
`github.com/kilic/bls12-381` and `snarkjs`, which implement pairings themselves, show none in their own source.

**Known gaps these repositories show:**

- **node-jsonwebtoken** has no production findings because it delegates to the `jws` package, which is not
  modelled. Applications calling `jsonwebtoken` are covered; the library's own internals are not.
- **forge** has no production findings because it *implements* the algorithms rather than calling a
  cryptographic API. PQCShift inventories usage, not implementations.
- **certbot**'s second MD5 call passes `usedforsecurity=False` through `**cast(Mapping[str, Any], {...})`,
  which is not followed, so it is reported like the first. Suppress it with the reason (an account ID,
  not a security use).
