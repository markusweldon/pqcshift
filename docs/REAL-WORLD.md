# Real-world scans

Public repositories scanned with PQShift 0.1.0 on 2026-12-03 (Node 22, one core, default policies), at
the commits shown. Reproduce with `git clone` at that commit and `npx pqshift scan`.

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

## What the review found

**No false positives in production code** in these six repositories after the fixes below. Every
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

**Known gaps these repositories show:**

- **node-jsonwebtoken** has no production findings because it delegates to the `jws` package, which is not
  modelled. Applications calling `jsonwebtoken` are covered; the library's own internals are not.
- **forge** has no production findings because it *implements* the algorithms rather than calling a
  cryptographic API. PQShift inventories usage, not implementations.
