# Competitive analysis

Finding cryptography in code is not new, and post-quantum scanners appeared quickly after NIST published
FIPS 203, 204 and 205. This page compares PQCShift with the open-source tools we found, from their own
READMEs and documentation as read on 2026-12-03. Projects move fast; if something here is out of date,
please open an issue or a pull request and we will correct it.

We have not benchmarked these tools against each other, so nothing below claims PQCShift is more accurate
than any of them.

## The tools

| Tool | Language | How it finds cryptography | Notable |
|---|---|---|---|
| [CBOMkit](https://github.com/cbomkit/cbomkit) with [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) and [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia) | Java, Go | SonarQube plugin with semantic rules for Java and Python; theia scans container images and directories | The reference CBOM toolset from the CBOM authors; container and certificate discovery |
| [quantakrypto/pqc-tools](https://github.com/quantakrypto/pqc-tools) | TypeScript | Detectors across 14 languages | MCP server with 16 tools including a `verify_fix` gate; GitHub Action; optional LLM triage; qProbe for endpoints |
| [PQCensus](https://github.com/XiantingWu/PQCensus) | Python | Python AST (stable); JavaScript/TypeScript by text matching (experimental) | Purpose-aware: an unknown purpose gets no migration target |
| [PostQuant](https://github.com/postquantdev/postquant) | | Regular expressions plus Tree-sitter AST patterns (11 Python, 7 JavaScript) | TLS endpoint grades |
| [open-quantum-secure](https://github.com/jimbo111/open-quantum-secure) | Go | Orchestrates external engines (ast-grep, Semgrep) | CycloneDX 1.7 CBOM; TLS probes; 0–100 readiness score |
| [ShorStop](https://github.com/shorstophq/shorstop) | Go | Go AST; patterns for other languages | Configuration files, PEM, 19 manifest formats; CycloneDX 1.6 CBOM |
| [CryptoScan](https://github.com/csnp/cryptoscan) | Go | Patterns | Readiness score; baseline that reports only new findings |
| QuantumSeal | Rust | Line-oriented regular expressions | Migration workbench with a score and diff |
| [PQC-MAT](https://github.com/AbstractionsLab/pqc-mat) | | CodeQL queries | Python, C and C++ |

## Where others are ahead

Being honest about this is the point of the page.

- **Languages.** PQCShift analyzes JavaScript, TypeScript, Python, Java and Go. pqc-tools covers 14
  languages; PQC-MAT and others cover C and C++, and several tools cover Rust and C#, which PQCShift only
  counts.
- **Beyond source code.** CBOMkit-theia scans container images; ShorStop reads configuration files and
  many manifest formats; open-quantum-secure, PostQuant and pqc-tools probe live TLS endpoints. PQCShift
  reads source, PEM files and npm, PyPI, Go and Maven/Gradle manifests, and makes no network connections.
- **Ecosystem.** CBOMkit is the most established CBOM toolset and integrates with SonarQube. pqc-tools ships more MCP tools and an optional LLM triage step.
- **Maturity.** PQCShift is alpha.

## Where PQCShift is different

| | PQCShift | Common elsewhere |
|---|---|---|
| **How detection works** | Real syntax trees for every supported language, with scope-aware binding resolution (imports, aliases, shadowing) and bounded constant propagation, so `createHash(ALG)` resolves when `ALG` is a constant and a local `sign()` that shadows an import is not reported | Regular expressions or text patterns for some or all languages in several of the tools above |
| **Purpose** | Every finding has a purpose that the API proves (sign, agree, encrypt, hash, derive). Unknown purpose means no automatic target, so ML-KEM is never offered for a signature or ML-DSA for key exchange | PQCensus shares this approach for Python |
| **Quantum vs classical** | Two separate statuses with a reason each. MD5 is broken today *and* Grover-affected; X25519 is fine today *and* quantum-vulnerable | In several tools, merged into one severity or score |
| **Scores** | None. Findings, standards and dates | 0–100 "readiness" scores in several tools |
| **Policies** | Versioned packs with the source, its verification status and retrieval date; phased levels evaluated as of any date (`--as-of 2036-01-01`) | Fixed severities, or dates embedded in rules |
| **Verification** | `verify` judges each change against the original purpose: `verified`, `still-vulnerable`, `inappropriate`, `weakened`, plus regressions anywhere in production code | Diff of findings, or a pass/fail check (pqc-tools has a `verify_fix` gate) |
| **Unresolved is a result** | Runtime-decided algorithms are reported as `unresolved` with what to find out | Varies |
| **Agents** | A read-only MCP server confined to its workspace, with untrusted-content instructions and a scan → explain → change → verify loop | Some tools offer MCP; pqc-tools has a larger tool set |
| **Install footprint** | One bundled npm package, zero runtime dependencies | Varies |
| **Remediation** | Hands SARIF to [OpenFix](https://github.com/markusweldon/openfix) to write the patch; `pqcshift verify` confirms it | Varies |

## Where PQCShift fits

PQCShift is for teams that need to answer *what do we migrate first, to what, and is it done?* for
JavaScript, TypeScript, Python, Java and Go services, in CI and in agent workflows. If you need C, C++ or Rust coverage,
container images or endpoint scanning today, use one of the tools above alongside it: CycloneDX CBOMs from
several tools can be combined.

## How to check our claims

- Detection rules and their tests: [RULES.md](RULES.md), `test/fixtures/detect`.
- Benchmark on our annotated corpus (not independent): [benchmarks/RESULTS.md](../benchmarks/RESULTS.md).
- Hand-reviewed scans of public projects: [REAL-WORLD.md](REAL-WORLD.md).
