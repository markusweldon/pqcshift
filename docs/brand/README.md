# PQCShift brand

PQCShift shares the family brand of [OpenFix](https://github.com/markusweldon/openfix) and
[CVErdict](https://github.com/markusweldon/cverdict): the same Ink, Signal Lime and hue roles, the same type,
the same voice. The README images are generated from one script so they stay consistent.

```bash
uv run --with fonttools --with brotli python docs/brand/build.py   # SVGs in docs/assets/
node docs/brand/png.mjs                                            # social-preview.png and site/public/og.png (needs Playwright)
```

Edit `build.py` and rerun it; don't hand-edit the SVGs in `docs/assets/`.

## Mark

Q-shift: a "Q" (quantum, and Q-Day) whose tail is an arrow breaking out of the ring, the shift from
classical to post-quantum cryptography. It uses the same line weight and ring language as OpenFix's mark.

| Use | File |
| --- | --- |
| README logo | `docs/assets/logo-dark.svg` (lime tile, Ink glyph, on a dark card) |
| Icon, avatar, favicon | `docs/assets/mark.svg` (Ink tile, lime glyph) |
| GitHub social preview (Settings → General → Social preview) | `docs/assets/social-preview.png` |
| Link previews for pqcshift.dev | `site/public/og.png` (the same image) |

Keep at least a quarter of the tile's width clear around the mark. Don't recolour it, outline it or put it
on a busy image.

## Colour

| Token | Hex | Use |
| --- | --- | --- |
| Signal Lime | `#C6F432` | The brand colour. Means *verified* and *post-quantum safe*. |
| Ink | `#0A0E16` | Backgrounds, and the mark's glyph on lime. |
| Blue | `#7DB2FF` | Deterministic steps: discover, classify, evaluate. Finding ids. |
| Violet | `#BFA2FF` | Anything a model does (an agent or OpenFix writing the change). |
| Amber | `#FFBE5C` | Outputs and human decisions: the plan, open questions. |
| Red | `#FF7B72` | Broken today, or quantum-vulnerable. |

The terminal output uses the same palette (`src/cli/text.ts`).

## Type

- **Space Grotesk** (400, 500, 700) for headings and labels.
- **JetBrains Mono** (500, 700) for commands, ids, file names, eyebrows and pills.

Both are under the SIL Open Font License 1.1 (`fonts/OFL-*.txt`). The SVGs embed a subset of each.

## Voice

Short, literal and checkable. *Models propose, code verifies.* Name the algorithm, the purpose, the file
and the standard. Never a score, never a quantum-computer date of our own.
