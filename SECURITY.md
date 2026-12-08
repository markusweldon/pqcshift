# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/markusweldon/pqcshift/security/advisories/new). Do
not open a public issue.

Include what you found, how to reproduce it (a minimal repository or file is ideal), and the impact. We aim
to acknowledge reports within three working days and to agree a disclosure date with you.

## Official packages and sites

PQCShift is published only as:

- the npm package [`pqcshift`](https://www.npmjs.com/package/pqcshift), with npm provenance linking each
  release to a commit in this repository and its Release workflow;
- the npm package [`pqshift`](https://www.npmjs.com/package/pqshift), the project's former name, held so
  nobody else can publish under it; it contains no code;
- release files on [GitHub Releases](https://github.com/markusweldon/pqcshift/releases);
- the website [pqcshift.dev](https://pqcshift.dev).

The project publishes nothing under the npm scope `@pqcshift`, and the domain pqshift.dev is not
connected to it. If you see a package or site that claims to be PQCShift and is not listed here, please
report it through the private reporting link above.

## Supported versions

PQCShift is alpha. Security fixes go into the latest release only.

## In scope

- Reading files outside the scanned directory or the MCP workspace (symlinks, path traversal, config
  paths).
- Any execution of code from the scanned repository.
- Private-key material, or absolute paths from the scanning machine, appearing in any output.
- Crashes or hangs from crafted input that bypass the size and depth limits.
- The MCP server performing writes, network requests, or acting outside its workspace.
- A verification result of `verified` for a change that is not an appropriate replacement.

## Out of scope

- Missed detections and false positives in general: please open an ordinary issue with a sample.
- Vulnerabilities in the scanned code (that is what PQCShift reports).
- Findings that require a compromised machine or Node.js runtime.

The design and its controls are described in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
