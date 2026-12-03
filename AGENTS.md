# AGENTS.md

Instructions for AI coding agents working **on this repository**. (To *use* PQShift from an agent, see
the MCP section of the [README](README.md#use-it-from-an-ai-agent-mcp).)

## What this is

PQShift is a deterministic static analyzer: detectors → observations → findings → policies → outputs. Read
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before changing anything in `src/`.

## Commands

```sh
npm ci
npm run typecheck        # tsc, strict
npm test                 # vitest: detection corpus, schemas, CLI, MCP, verify, docs drift
npm run build            # dist/pqshift.mjs (single file, no runtime dependencies)
npm run pqshift -- scan test/fixtures/project   # run from source
npm run bench            # rewrites benchmarks/RESULTS.md
npm run examples         # rewrites examples/
npm run docs:rules       # rewrites docs/RULES.md (a test fails if it is stale)
```

Run `npm run typecheck && npm test` before every commit.

## Rules that must not be broken

1. **No fabricated facts.** Every algorithm status, date and standard reference must come from the cited
   source. If you cannot verify it, leave it out or mark it, as `cnsa-2.0` is marked `secondary`.
2. **No scores.** Do not add a readiness score, risk number or "percentage quantum-safe".
3. **Purpose before target.** Never add a migration target for `unknown` purpose. ML-KEM is never a target
   for signatures; ML-DSA/SLH-DSA never for key establishment.
4. **Quantum and classical stay separate.** Do not merge them into one severity.
5. **Unresolved is honest.** If the algorithm is not visible in the source, the finding is `unresolved`;
   do not guess from variable names.
6. **The scanned repository is untrusted.** Never execute, import or `require` anything from it; never
   follow symlinks; never put private-key bytes or absolute paths in output. See
   [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
7. **Deterministic.** No clocks, randomness or environment in findings; time-dependent judgments use the
   scan's `asOf` date.
8. **No runtime dependencies.** Add packages as `devDependencies`; the bundle inlines them. Check the
   license is compatible with Apache-2.0.
9. **The browser-safe core stays browser-safe.** `src/detectors/code.ts`, `src/core/findings.ts`,
   `src/core/check.ts`, `src/registry`, `src/rules`, `src/policy/engine.ts` and `src/export` must not import
   Node built-ins.

## Adding or changing a detection rule

1. Add the rule to `src/rules/js.ts` or `src/rules/python.ts`: an `id`, a `version`, the canonical `apis`
   it handles, and a `handle(site)` that returns Drafts. Use helpers in `src/rules/helpers.ts`.
2. Bump `version` when an existing rule's output changes (fingerprints include the rule id, not the
   version, so baselines survive).
3. Add annotated lines to `test/fixtures/detect/*`: `// pqs: <algorithm|?> <purpose> [key=value ...]` on
   each line that must produce a finding (several separated by ` ; `), plus nearby lines that must **not**
   produce one.
4. `npm test`, `npm run bench`, `npm run docs:rules`.

## Adding an algorithm

Add it to `src/registry/algorithms.ts` with its CycloneDX primitive, quantum status and reason, a classical
verdict function, NIST category and references; add names to `src/registry/normalize.ts`; add tests to
`test/classify.test.ts`.

## Changing a policy pack

Packs are in `src/policy/packs.ts`. Change the pack `version`, keep `source` accurate (URL, `verification`,
`retrieved`), and update [docs/POLICIES.md](docs/POLICIES.md).

## Commits

Small, focused commits with a message that says why. Do not commit `dist/`, `node_modules/`, scan output or
private keys (tests generate keys at run time).
