# Benchmark results

PQCShift 0.1.0 on Node v22.23.5, 2026-12-06. Reproduce with `npm run bench`.

## Detection on the annotated corpus

The corpus (`test/fixtures/detect`) annotates every line that must produce a finding; every other line must produce none. It was written by the PQCShift authors to cover each rule, so these numbers catch regressions; they are **not** an independent accuracy measurement.

| | |
|---|---:|
| Expected findings | 241 |
| Precision (call sites) | 100.0% |
| Recall (call sites) | 100.0% |
| Algorithm and purpose exactly right | 241 of 241 (100.0%) |

| File | Expected | Found | False positives | Missed |
|---|---:|---:|---:|---:|
| Jca.java | 39 | 39 | 0 | 0 |
| apache-ssl.conf | 12 | 12 | 0 | 0 |
| authorized_keys | 7 | 7 | 0 | 0 |
| go_crypto.go | 33 | 33 | 0 | 0 |
| id_fixture.pub | 1 | 1 | 0 | 0 |
| known_hosts | 2 | 2 | 0 | 0 |
| libraries.ts | 23 | 23 | 0 | 0 |
| nginx.conf | 11 | 11 | 0 | 0 |
| node-crypto.ts | 36 | 36 | 0 | 0 |
| python_libs.py | 43 | 43 | 0 | 0 |
| sshd_config | 24 | 24 | 0 | 0 |
| webcrypto-tls.ts | 10 | 10 | 0 | 0 |

## Throughput

880 files, 5.9 MiB, 9,640 findings: **1321 ms** (best of 3), about 666 files per second on one core.

## Real projects

Scans of public repositories are run by hand before each release and recorded in [docs/REAL-WORLD.md](../docs/REAL-WORLD.md).
