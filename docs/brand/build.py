# ruff: noqa: E501
"""Build the PQCShift brand images in docs/assets/.

Run from the repository root:

    uv run --with fonttools --with brotli python docs/brand/build.py

Writes mark.svg, logo-dark.svg, how-it-works-dark.svg and social-preview.svg. The PNG social preview is
rendered from the SVG by `node docs/brand/png.mjs` (Playwright).

The tokens, fonts and drawing helpers match the OpenFix and CVErdict brand builds, so the family reads as
one. Every SVG embeds a subset of Space Grotesk and JetBrains Mono (SIL OFL 1.1, see docs/brand/fonts/), so
the images look the same everywhere, including inside GitHub's <img> sandbox. Brand rules live in
docs/brand/README.md. Edit this file and rerun it; don't hand-edit the SVGs.
"""

from __future__ import annotations

import base64
import io
import json
import math
import os
import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont

HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent / "assets"
ICONS = json.loads((HERE / "icons.json").read_text())

# --------------------------------------------------------------------------------------------
# Brand tokens
# --------------------------------------------------------------------------------------------

LIME = "#C6F432"  # Signal Lime: the brand colour. "Verified".
INK = "#0A0E16"  # Ink: the brand dark.

THEMES = {
    "dark": dict(
        name="dark",
        bg="#0A0E16",
        frame="#1C2433",
        dot="#182030",
        panel="#0F141F",
        raised="#141B28",
        line="#232D3F",
        text="#F2F5FA",
        muted="#A3ADBF",
        faint="#6C7689",
        glow=LIME,
        glow_opacity=0.10,
        tile=LIME,
        tile_ink=INK,
        icon="#DCE2EC",
        blue="#7DB2FF",
        blue_tint="#132541",
        violet="#BFA2FF",
        violet_tint="#241C40",
        lime=LIME,
        lime_text=LIME,
        lime_tint="#1D2A0B",
        amber="#FFBE5C",
        amber_tint="#33230B",
        neutral_tint="#1A2130",
        red="#FF7B72",
        red_tint="#3A1A1C",
    ),
}

FONTS = {
    ("sans", 400): "space-grotesk-latin-400-normal.woff2",
    ("sans", 500): "space-grotesk-latin-500-normal.woff2",
    ("sans", 700): "space-grotesk-latin-700-normal.woff2",
    ("mono", 500): "jetbrains-mono-latin-500-normal.woff2",
    ("mono", 700): "jetbrains-mono-latin-700-normal.woff2",
}
FAMILY = {
    "sans": "PQSans, 'Space Grotesk', -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif",
    "mono": "PQMono, 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
}
_ttf = {k: TTFont(HERE / "fonts" / v) for k, v in FONTS.items()}
_cmaps = {k: f.getBestCmap() for k, f in _ttf.items()}


def measure(s: str, size: float, font: str = "sans", weight: int = 500, ls: float = 0.0) -> float:
    f, cmap = _ttf[(font, weight)], _cmaps[(font, weight)]
    upm, hmtx = f["head"].unitsPerEm, f["hmtx"]
    w = sum(hmtx[cmap.get(ord(c), "space")][0] for c in s)
    return w * size / upm + ls * size * len(s)


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def f(n: float) -> str:
    return f"{n:.2f}".rstrip("0").rstrip(".")


# --------------------------------------------------------------------------------------------
# A tiny SVG canvas that remembers which glyphs it used, for font subsetting
# --------------------------------------------------------------------------------------------


class Canvas:
    def __init__(self, w: int, h: int, label: str):
        self.w, self.h, self.label = w, h, label
        self.defs: list[str] = []
        self.out: list[str] = []
        self.glyphs: dict[tuple[str, int], set[str]] = {}

    def add(self, s: str) -> None:
        self.out.append(s)

    def text(self, x, y, s, size, fill, font="sans", weight=500, anchor="start", ls=0.0, opacity=None):
        self.glyphs.setdefault((font, weight), set()).update(s)
        extra = f' letter-spacing="{f(ls * size)}"' if ls else ""
        extra += f' opacity="{opacity}"' if opacity is not None else ""
        self.add(
            f'<text x="{f(x)}" y="{f(y)}" font-family="{FAMILY[font]}" font-size="{f(size)}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{extra}>{esc(s)}</text>'
        )

    def spans(self, x, y, parts, size, font="sans", weight=500, anchor="start", ls=0.0):
        """parts: list of (text, fill) or (text, fill, weight). One <text> with coloured <tspan>s."""
        inner = []
        for p in parts:
            t, fill = p[0], p[1]
            w = p[2] if len(p) > 2 else weight
            self.glyphs.setdefault((font, w), set()).update(t)
            inner.append(f'<tspan fill="{fill}" font-weight="{w}">{esc(t)}</tspan>')
        extra = f' letter-spacing="{f(ls * size)}"' if ls else ""
        self.add(
            f'<text x="{f(x)}" y="{f(y)}" font-family="{FAMILY[font]}" font-size="{f(size)}" text-anchor="{anchor}"{extra}>{"".join(inner)}</text>'
        )

    def rect(self, x, y, w, h, rx=0, fill="none", stroke=None, sw=1, extra=""):
        s = f' stroke="{stroke}" stroke-width="{f(sw)}"' if stroke else ""
        self.add(f'<rect x="{f(x)}" y="{f(y)}" width="{f(w)}" height="{f(h)}" rx="{f(rx)}" fill="{fill}"{s}{extra}/>')

    def line(self, x1, y1, x2, y2, stroke, sw=1.5, extra=""):
        self.add(
            f'<line x1="{f(x1)}" y1="{f(y1)}" x2="{f(x2)}" y2="{f(y2)}" stroke="{stroke}" stroke-width="{f(sw)}"{extra}/>'
        )

    def path(self, d, fill="none", stroke=None, sw=1.5, extra=""):
        s = (
            f' stroke="{stroke}" stroke-width="{f(sw)}" stroke-linecap="round" stroke-linejoin="round"'
            if stroke
            else ""
        )
        self.add(f'<path d="{d}" fill="{fill}"{s}{extra}/>')

    def icon(self, name, x, y, size, fill):
        ic = ICONS[name]
        vb = [float(v) for v in ic["viewBox"].split()]
        h = size * vb[3] / vb[2]
        paths = "".join(f'<path d="{d}"/>' for d in ic["paths"])
        self.add(
            f'<svg x="{f(x)}" y="{f(y + (size - h) / 2)}" width="{f(size)}" height="{f(h)}" viewBox="{ic["viewBox"]}"><g fill="{fill}">{paths}</g></svg>'
        )

    def arrow(self, x1, y1, x2, y2, stroke, sw=1.75, head=6.0, dash=None):
        ang = math.atan2(y2 - y1, x2 - x1)
        d = f"M{f(x1)} {f(y1)} L{f(x2)} {f(y2)}"
        a1, a2 = ang + math.radians(150), ang - math.radians(150)
        hd = f"M{f(x2 + head * math.cos(a1))} {f(y2 + head * math.sin(a1))} L{f(x2)} {f(y2)} L{f(x2 + head * math.cos(a2))} {f(y2 + head * math.sin(a2))}"
        ex = f' stroke-dasharray="{dash}"' if dash else ""
        self.path(d, stroke=stroke, sw=sw, extra=ex)
        self.path(hd, stroke=stroke, sw=sw)

    def svg(self) -> str:
        style = font_css(self.glyphs)
        defs = f"<defs><style>{style}</style>{''.join(self.defs)}</defs>"
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" width="{self.w}" height="{self.h}" role="img" aria-label="{esc(self.label)}">'
            f"{defs}{''.join(self.out)}</svg>\n"
        )


def font_css(glyphs: dict[tuple[str, int], set[str]]) -> str:
    rules = []
    for (font, weight), chars in sorted(glyphs.items()):
        opts = subset.Options()
        opts.flavor = "woff2"
        opts.layout_features = ["kern", "liga"]
        opts.name_IDs = []
        opts.notdef_outline = True
        tt = TTFont(HERE / "fonts" / FONTS[(font, weight)])
        sub = subset.Subsetter(opts)
        sub.populate(text="".join(sorted(chars)) + " ")
        sub.subset(tt)
        buf = io.BytesIO()
        tt.flavor = "woff2"
        tt.save(buf)
        b64 = base64.b64encode(buf.getvalue()).decode()
        fam = "PQSans" if font == "sans" else "PQMono"
        rules.append(
            f"@font-face{{font-family:{fam};font-weight:{weight};src:url(data:font/woff2;base64,{b64}) format('woff2')}}"
        )
    return "".join(rules)



# --------------------------------------------------------------------------------------------
# The mark: Q-shift. A "Q" (quantum, Q-Day) whose tail is an arrow breaking out of the ring: the
# shift from classical to post-quantum. Same line language as OpenFix's ring-and-check mark.
# --------------------------------------------------------------------------------------------

MARK_PATHS = (
    "M33.64 43.27 A15 15 0 1 1 43.27 33.64",  # the ring, open where the tail leaves it
    "M35 35 L49 49 M49 39.5 V49 H39.5",  # the tail: a shift arrow
)
MARK_STROKE = 6.5


def mark(c: Canvas, x: float, y: float, size: float, tile: str, ink: str, rx_ratio: float = 0.27) -> None:
    s = size / 64
    paths = "".join(
        f'<path d="{d}" fill="none" stroke="{ink}" stroke-width="{MARK_STROKE}" stroke-linecap="round" stroke-linejoin="round"/>'
        for d in MARK_PATHS
    )
    c.add(
        f'<g transform="translate({f(x)} {f(y)}) scale({f(s)})">'
        f'<rect width="64" height="64" rx="{f(64 * rx_ratio)}" fill="{tile}"/>{paths}</g>'
    )


def background(c: Canvas, T: dict, glow_at=(1.0, 0.0), card: bool = True) -> None:
    """The dot grid and glow. card=True draws a rounded, framed card; False fills edge to edge (social images,
    which GitHub and LinkedIn crop and round themselves)."""
    rx, inset = (20, 1) if card else (0, 0)
    c.defs.append(
        f'<pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="1.5" cy="1.5" r="1.1" fill="{T["dot"]}"/></pattern>'
        f'<radialGradient id="glow" cx="{glow_at[0]}" cy="{glow_at[1]}" r="0.75"><stop offset="0" stop-color="{T["glow"]}" stop-opacity="{T["glow_opacity"]}"/><stop offset="1" stop-color="{T["glow"]}" stop-opacity="0"/></radialGradient>'
        f'<clipPath id="frame"><rect x="{inset}" y="{inset}" width="{c.w - 2 * inset}" height="{c.h - 2 * inset}" rx="{rx}"/></clipPath>'
    )
    c.rect(inset, inset, c.w - 2 * inset, c.h - 2 * inset, rx, T["bg"])
    c.add('<g clip-path="url(#frame)">')
    c.rect(0, 0, c.w, c.h, fill="url(#dots)")
    c.rect(0, 0, c.w, c.h, fill="url(#glow)")
    c.add("</g>")
    if card:
        c.rect(1, 1, c.w - 2, c.h - 2, 20, "none", T["frame"])


def headline(c: Canvas, T: dict, x, y, size, plain: str, hl: str = "", ls=-0.02, weight=700) -> None:
    """Plain text followed by the brand-highlighted part in lime."""
    c.spans(x, y, [(plain, T["text"]), (hl, T["lime"])], size, weight=weight, ls=ls)


def header(c: Canvas, T: dict, eyebrow: str, title: tuple[str, str], chip_parts) -> None:
    mark(c, 32, 30, 46, T["tile"], T["tile_ink"])
    c.spans(94, 44, [("PQCSHIFT", T["text"], 700), ("  /  " + eyebrow, T["faint"], 500)], 12, font="mono", ls=0.14)
    headline(c, T, 93, 75, 28, *title)
    # terminal-style chip on the right
    w = sum(measure(p[0], 15, "mono", 500) for p in chip_parts) + 36
    x = c.w - 32 - w
    c.rect(x, 36, w, 38, 10, T["panel"], T["line"])
    c.spans(x + 18, 60, chip_parts, 15, font="mono")


def pill(c, x, y, s, fg, bg, size=11.5, center=False, h=24, stroke=None):
    w = measure(s, size, "mono", 700, 0.12) + 22
    x0 = x - w / 2 if center else x
    c.rect(x0, y, w, h, h / 2, bg, stroke)
    c.text(
        x0 + w / 2 - 0.06 * size,
        y + h / 2 + size * 0.36,
        s,
        size,
        fg,
        font="mono",
        weight=700,
        anchor="middle",
        ls=0.12,
    )
    return w


def chip(c, x, y, w, s, T, fg=None, bg=None, stroke=None, font="sans", weight=500, size=14, h=30):
    c.rect(x, y, w, h, 8, bg or T["raised"], stroke if stroke is not None else T["line"])
    c.text(x + w / 2, y + h / 2 + size * 0.35, s, size, fg or T["text"], font=font, weight=weight, anchor="middle")


def small_arrow(c, x, y, color, length=12):
    c.arrow(x, y, x + length, y, color, sw=1.5, head=4.5)


def check(c, cx, cy, r, T):
    c.add(
        f'<circle cx="{f(cx)}" cy="{f(cy)}" r="{f(r)}" fill="{T["lime_tint"]}" stroke="{T["lime"]}" stroke-width="1.25"/>'
    )
    c.path(
        f"M{f(cx - r * 0.42)} {f(cy + r * 0.02)} L{f(cx - r * 0.1)} {f(cy + r * 0.36)} L{f(cx + r * 0.45)} {f(cy - r * 0.34)}",
        stroke=T["lime"],
        sw=1.9,
    )




def cross(c, cx, cy, r, T):
    c.add(f'<circle cx="{f(cx)}" cy="{f(cy)}" r="{f(r)}" fill="{T["red_tint"]}" stroke="{T["red"]}" stroke-width="1.25"/>')
    d = r * 0.36
    c.path(f"M{f(cx - d)} {f(cy - d)} L{f(cx + d)} {f(cy + d)} M{f(cx + d)} {f(cy - d)} L{f(cx - d)} {f(cy + d)}", stroke=T["red"], sw=1.9)


def query(c, cx, cy, r, T):
    c.add(f'<circle cx="{f(cx)}" cy="{f(cy)}" r="{f(r)}" fill="{T["amber_tint"]}" stroke="{T["amber"]}" stroke-width="1.25"/>')
    c.text(cx, cy + r * 0.42, "?", r * 1.25, T["amber"], font="mono", weight=700, anchor="middle")


def tag(c, T, x, y, s, fg, bg, size=12.5, font="mono", weight=500, h=24):
    w = measure(s, size, font, weight) + 16
    c.rect(x, y, w, h, 6, bg)
    c.text(x + 8, y + h / 2 + size * 0.36, s, size, fg, font=font, weight=weight)
    return w


# --------------------------------------------------------------------------------------------
# Logo lockup and mark
# --------------------------------------------------------------------------------------------


def logo(T: dict) -> str:
    c = Canvas(640, 180, "PQCShift")
    background(c, T)
    mark(c, 36, 38, 104, T["tile"], T["tile_ink"])
    headline(c, T, 164, 106, 68, "PQC", "Shift", ls=-0.035)
    c.text(167, 140, "post-quantum cryptography migration, verified", 17, T["muted"], font="mono", weight=500, ls=-0.01)
    return c.svg()


def mark_svg() -> str:
    c = Canvas(64, 64, "PQCShift")
    mark(c, 0, 0, 64, INK, LIME)
    return c.svg()


# --------------------------------------------------------------------------------------------
# How it works: discover, classify, evaluate, plan, verify
# --------------------------------------------------------------------------------------------


def how_it_works(T: dict) -> str:
    c = Canvas(1280, 700, "How PQCShift works: discover, classify, evaluate, plan, verify.")
    background(c, T, glow_at=(0.85, 0.0))
    header(
        c, T, "HOW IT WORKS", ("Find it. Plan it. ", "Prove it."),
        [("$ ", T["lime_text"], 700), ("npx pqcshift ", T["text"]), ("scan", T["muted"])],
    )

    X0, W, GAP, Y, H = 32, 220, 29, 160, 380
    cols = [X0 + i * (W + GAP) for i in range(5)]
    accents = ["blue", "blue", "blue", "amber", "lime"]
    for a, b, label, acc in [(0, 2, "DETERMINISTIC · LOCAL · NO NETWORK", "blue"), (3, 3, "YOU DECIDE", "amber"), (4, 4, "CODE VERIFIES", "lime")]:
        x1, x2 = cols[a] + 4, cols[b] + W - 4
        mid = (x1 + x2) / 2
        tw = measure(label, 11.5, "mono", 700, 0.12) + 22
        fg = T["lime_text"] if acc == "lime" else T[acc]
        c.line(x1, 124, mid - tw / 2 - 8, 124, T[acc], 1.5, ' stroke-linecap="round" opacity="0.55"')
        c.line(mid + tw / 2 + 8, 124, x2, 124, T[acc], 1.5, ' stroke-linecap="round" opacity="0.55"')
        c.add(f'<circle cx="{f(x1)}" cy="124" r="2.5" fill="{T[acc]}"/><circle cx="{f(x2)}" cy="124" r="2.5" fill="{T[acc]}"/>')
        pill(c, mid, 112, label, fg, T[acc + "_tint"], center=True)

    titles = ["Discover", "Classify", "Evaluate", "Plan", "Verify"]
    footers = ["never runs your code", "registry + reasons", "--as-of 2036-01-01", "pqcshift plan", "pqcshift verify"]
    for i, x in enumerate(cols):
        acc = T[accents[i]]
        hero = i == 4
        if hero:
            c.defs.append('<filter id="halo" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="14"/></filter>')
            c.rect(x + 6, Y + 10, W - 12, H - 10, 16, T["lime"], extra=' opacity="0.22" filter="url(#halo)"')
        c.rect(x, Y, W, H, 14, T["raised"] if hero else T["panel"], T["lime"] if hero else T["line"], 1.5 if hero else 1)
        c.path(f"M{x + 18} {Y + 0.75} h{W - 36}", stroke=acc, sw=3)
        c.text(x + 20, Y + 44, f"0{i + 1}", 13, T["lime_text"] if accents[i] == "lime" else acc, font="mono", weight=700)
        c.text(x + 48, Y + 45, titles[i], 23, T["text"], weight=700, ls=-0.02)
        c.line(x + 20, Y + 66, x + W - 20, Y + 66, T["line"], 1)
        c.line(x + 20, Y + H - 42, x + W - 20, Y + H - 42, T["line"], 1)
        c.text(x + W / 2, Y + H - 17, footers[i], 12.5, T["faint"], font="mono", weight=500, anchor="middle")
        if i < 4:
            c.arrow(x + W + 7, Y + 39, x + W + GAP - 7, Y + 39, T["faint"], sw=1.75, head=5)

    # 1 Discover
    x = cols[0]
    for k, n in enumerate(["JavaScript", "TypeScript", "Python", "PEM · X.509", "package.json", "PyPI"]):
        chip(c, x + 20 + (k % 2) * 96, Y + 88 + (k // 2) * 40, 88, n, T, size=12.5)
    small_arrow(c, x + 22, Y + 226, T["blue"])
    c.text(x + 42, Y + 231, "syntax trees,", 14.5, T["muted"])
    c.text(x + 42, Y + 252, "not regex", 14.5, T["muted"])
    c.text(x + 20, Y + 290, "imports · aliases", 13, T["text"], font="mono")
    c.text(x + 20, Y + 312, "constants · scopes", 13, T["text"], font="mono")

    # 2 Classify
    x = cols[1]
    c.text(x + 20, Y + 96, "RSA-2048", 18, T["text"], font="mono", weight=700)
    c.text(x + 20, Y + 118, "signs JWTs", 14, T["muted"])
    rows = [("quantum", "vulnerable", "red"), ("classical", "adequate", "lime"), ("purpose", "authentication", "blue")]
    for k, (a, b, tone) in enumerate(rows):
        cy = Y + 140 + k * 38
        c.text(x + 20, cy + 17, a, 13, T["faint"], font="mono")
        tag(c, T, x + 92, cy, b, T["lime_text"] if tone == "lime" else T[tone], T[tone + "_tint"], size=12)
    c.text(x + 20, Y + 280, "Two statuses,", 14.5, T["text"], weight=700)
    c.text(x + 20, Y + 302, "never one score.", 14.5, T["text"], weight=700)

    # 3 Evaluate
    x = cols[2]
    for k, n in enumerate(["nist-transitions", "us-omb-m-26-15", "cnsa-2.0", "your-pack.yaml"]):
        cy = Y + 86 + k * 34
        c.rect(x + 20, cy, 3, 24, 1.5, T["blue"])
        c.text(x + 32, cy + 17, n, 13.5, T["text"], font="mono")
    # timeline
    ty = Y + 262
    c.line(x + 24, ty, x + W - 24, ty, T["line"], 2)
    for px, yr, col in [(x + 40, "today", "amber"), (x + 110, "2028", "amber"), (x + 180, "2032", "red")]:
        c.add(f'<circle cx="{f(px)}" cy="{f(ty)}" r="5" fill="{T[col]}"/>')
        c.text(px, ty + 24, yr, 12.5, T["muted"], font="mono", anchor="middle")
    c.text(x + 110, ty - 14, "deprecated", 11.5, T["faint"], font="mono", anchor="middle")
    c.text(x + 180, ty - 14, "error", 11.5, T["red"], font="mono", anchor="middle")

    # 4 Plan
    x = cols[3]
    plan = [("1", "Broken today", "MD5, DES, ECB"), ("2", "Key exchange", "harvest now, decrypt later"), ("3", "Signatures", "ML-DSA, SLH-DSA"), ("?", "Investigate", "purpose unknown: no target")]
    for k, (n, a, b) in enumerate(plan):
        cy = Y + 84 + k * 56
        c.rect(x + 20, cy, 24, 24, 6, T["amber_tint"])
        c.text(x + 32, cy + 17, n, 13, T["amber"], font="mono", weight=700, anchor="middle")
        c.text(x + 54, cy + 17, a, 15, T["text"], weight=700)
        c.text(x + 54, cy + 37, b, 12.5, T["muted"])

    # 5 Verify
    x = cols[4]
    checks = [
        ("ok", "RSA → ML-DSA-65", "verified"),
        ("bad", "RSA → ECDSA", "still vulnerable"),
        ("bad", "signature → ML-KEM", "inappropriate"),
        ("ok", "new crypto elsewhere", "no regressions"),
    ]
    for k, (kind, a, b) in enumerate(checks):
        cy = Y + 98 + k * 56
        (check if kind == "ok" else cross)(c, x + 31, cy - 5, 9.5, T)
        c.text(x + 50, cy, a, 14, T["text"], weight=700)
        c.text(x + 50, cy + 20, b, 13, T["lime_text"] if kind == "ok" else T["red"], font="mono")

    def callout(cx, parts, tone, y):
        size = 14.5
        w = sum(measure(p[0], size, "sans", p[2] if len(p) > 2 else 500) for p in parts) + 56
        c.line(cx, Y + H + 2, cx, y, T["faint"], 1.5, ' stroke-dasharray="3 5" stroke-linecap="round"')
        c.rect(cx - w / 2, y, w, 40, 20, T["raised"], T["line"])
        c.add(f'<circle cx="{f(cx - w / 2 + 22)}" cy="{f(y + 20)}" r="4" fill="{T[tone]}"/>')
        c.spans(cx - w / 2 + 36, y + 25, parts, size)

    callout(cols[1] + W / 2, [("Purpose unknown? ", T["text"], 700), ("Questions, not a guess.", T["muted"])], "amber", Y + H + 30)
    gap_x = cols[3] + W + GAP / 2
    callout(gap_x, [("You, OpenFix or an agent ", T["violet"], 700), ("change the code.", T["muted"])], "violet", Y + H + 30)

    # outputs strip
    y = Y + H + 96
    c.rect(32, y, c.w - 64, 48, 24, T["panel"], T["line"])
    c.add(f'<circle cx="58" cy="{f(y + 24)}" r="4.5" fill="{T["amber"]}"/>')
    c.spans(74, y + 29.5, [("Outputs  ", T["text"], 700), ("terminal · JSON · CycloneDX 1.7 CBOM · SARIF 2.1.0 · Markdown plan · read-only MCP server", T["muted"])], 15)
    return c.svg()


# --------------------------------------------------------------------------------------------
# Social preview
# --------------------------------------------------------------------------------------------


def share_background(c: Canvas, T: dict) -> None:
    """The site's hero background: a line grid that fades in from the left, a lime glow top right, a faint violet one."""
    c.defs.append(
        '<pattern id="grid" width="60" height="60" patternUnits="userSpaceOnUse"><path d="M60 0H0V60" fill="none" stroke="#fff" stroke-opacity="0.045"/></pattern>'
        '<linearGradient id="fade"><stop offset="0.15" stop-color="#000"/><stop offset="0.6" stop-color="#fff"/></linearGradient>'
        f'<mask id="gridmask"><rect width="{c.w}" height="{c.h}" fill="url(#fade)"/></mask>'
        f'<radialGradient id="lime" gradientUnits="userSpaceOnUse" cx="{c.w * 0.92}" cy="0" r="480"><stop offset="0" stop-color="{T["lime"]}" stop-opacity="0.15"/><stop offset="1" stop-color="{T["lime"]}" stop-opacity="0"/></radialGradient>'
        f'<radialGradient id="violet" gradientUnits="userSpaceOnUse" cx="{c.w * 0.62}" cy="{c.h * 0.3}" r="460"><stop offset="0" stop-color="#7B5CFF" stop-opacity="0.08"/><stop offset="1" stop-color="#7B5CFF" stop-opacity="0"/></radialGradient>'
    )
    c.rect(0, 0, c.w, c.h, fill=T["bg"])
    c.rect(0, 0, c.w, c.h, fill="url(#violet)")
    c.rect(0, 0, c.w, c.h, fill="url(#lime)")
    c.rect(0, 0, c.w, c.h, fill="url(#grid)", extra=' mask="url(#gridmask)"')



def social(T: dict) -> str:
    """The share card: the site's hero at its simulated Q-Day. The sessions keyed with ECDH open, the
    ones on ML-KEM stay sealed. The secrets are the made-up ones in site/src/hero/wall.ts."""
    c = Canvas(1280, 640, "PQCShift: every key that breaks on Q-Day. Found, planned, verified.")
    share_background(c, T)
    mark(c, 72, 58, 78, T["tile"], T["tile_ink"])
    c.text(171, 119, "PQCShift", 66, T["text"], weight=700, ls=-0.03)
    lines = [("Every key that", "text"), ("breaks on Q-Day.", "text"), ("Found, planned,", "lime"), ("verified.", "lime")]
    for k, (s, col) in enumerate(lines):
        c.text(70, 300 + k * 78, s, 71, T[col], weight=700, ls=-0.034)

    # The panel runs off the right edge, so keep its contents inside x = 1240: some sites crop the sides.
    x, y, h = 668, 46, 548
    c.defs.append(
        '<filter id="halo" x="-30%" y="-30%" width="160%" height="160%"><feGaussianBlur stdDeviation="44"/></filter>'
        '<filter id="hot" x="-10%" y="-80%" width="120%" height="260%"><feGaussianBlur stdDeviation="9" result="g"/><feMerge><feMergeNode in="g"/><feMergeNode in="SourceGraphic"/></feMerge></filter>'
        '<linearGradient id="panel" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#1B1D33"/><stop offset="1" stop-color="#10131F"/></linearGradient>'
    )
    c.rect(x, y, 660, h, 28, "#7B5CFF", extra=' opacity="0.22" filter="url(#halo)"')
    c.rect(x, y, 660, h, 28, "url(#panel)", "#343A52", 2)
    c.text(x + 28, y + 56, "Q-Day (simulated)", 28, T["violet"], font="mono", weight=700, ls=-0.03)
    rows = [
        ("ECDH", "password=Summer2026!"),
        ("ML-KEM", "ed bf 88 46 5f 03 ad"),
        ("ECDH", "otp=482913"),
        ("ECDH", "wire $250,000"),
        ("ML-KEM", "ed 29 ab 14 c2 56 e7"),
        ("ECDH", "GET /patients/88213"),
        ("ML-KEM", "d8 50 56 79 1a 38 43"),
    ]
    for k, (kex, s) in enumerate(rows):
        cy = y + 104 + k * 63
        sealed = kex == "ML-KEM"
        c.text(x + 28, cy + 11, kex, 31, T["lime"] if sealed else "#8F97A8", font="mono", weight=700, ls=-0.032)
        if not sealed:
            c.add('<g filter="url(#hot)">')
        c.text(x + 158, cy + 11, s, 31, "#8BA04A" if sealed else "#FF8A80", font="mono", weight=700, ls=-0.032)
        if sealed:
            c.path(f"M{x + 536} {cy + 1} l8 8 l14 -17", stroke=T["lime"], sw=5)
        else:
            c.add("</g>")
            c.path(f"M{x + 538} {cy - 9} l18 18 M{x + 556} {cy - 9} l-18 18", stroke=T["red"], sw=5)
    return c.svg()


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    T = THEMES["dark"]
    out = {
        "mark.svg": mark_svg(),
        "logo-dark.svg": logo(T),
        "how-it-works-dark.svg": how_it_works(T),
        "social-preview.svg": social(T),
    }
    for fn, svg in out.items():
        (ASSETS / fn).write_text(svg)
        print(f"wrote docs/assets/{fn} ({len(svg) / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
