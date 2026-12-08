# Contributing to PQCShift

Thank you for helping. The most valuable contributions are:

- **Samples PQCShift gets wrong.** A false positive, a missed call, a wrong purpose. Open an issue with the
  smallest code that shows it, or a pull request adding it to `test/fixtures/detect` with the expected
  annotation.
- **New library rules** for JavaScript, TypeScript or Python.
- **Corrections to standards data**: a date, a status or a reference, with a link to the primary source.

## Development

Node 22.12 or later.

```sh
npm ci
npm run typecheck
npm test
npm run pqcshift -- scan path/to/repo
```

The website (pqcshift.dev) lives in `site/`. `npm run site:dev` serves it locally; its playground runs the
same engine as the CLI through `src/core/snippet.ts`, so the engine's browser-safe modules must not import
Node built-ins (a test enforces this). Text on the site that shows command output must be copied from a
real run, not written by hand.

[AGENTS.md](AGENTS.md) describes the project's rules and how to add a detection rule, an algorithm or a
policy change; it applies to people too.

## Pull requests

- Keep each pull request to one change, with tests. Every rule needs positive and negative cases in the
  annotated corpus.
- `npm run typecheck && npm test` must pass. If you change rules, run `npm run docs:rules` and
  `npm run bench` and commit the results.
- Do not add runtime dependencies.
- Facts about standards must cite the primary source.

## Releasing

1. Set `version` in `package.json` and move the CHANGELOG entry out of "unreleased".
2. Merge to `main`, then tag it: `git tag v0.1.0 && git push origin v0.1.0`.
3. The Release workflow checks the tag matches `package.json`, runs the tests, publishes to npm with
   provenance (tags with a hyphen go to the `next` dist-tag) and creates the GitHub release with the
   bundle attached. It uses npm trusted publishing, so no npm token is stored: the `pqcshift` package's
   trusted publisher on npmjs.com names this repository, `release.yml` and the `npm` environment.

By contributing, you agree that your contribution is licensed under the [MIT License](LICENSE).
