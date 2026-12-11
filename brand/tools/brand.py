"""Hushporter brand sources: the Stand-in mark (A2, Block) and every SVG built from it.

Run `python3 brand/tools/brand.py` from the repo root to rewrite brand/src/. Geometry is in a 100 x 100 box.
"""
import os
import struct

VARIANTS = {
    # sw: bracket stroke, xl: bracket spine x, arm: arm end x, y0/y1: top/bottom, r: corner radius,
    # bar: (x, y, w, h, rx) of the sealed bar
    "A1": dict(name="Pill", sw=9.5, xl=18, arm=36, y0=17, y1=83, r=6, bar=(31, 42.5, 38, 15, 7.5)),
    "A2": dict(name="Block", sw=11, xl=19, arm=37, y0=16, y1=84, r=4.5, bar=(32, 41, 36, 18, 4)),
    "A3": dict(name="Fine", sw=8, xl=17, arm=38, y0=18, y1=82, r=8, bar=(32, 44, 36, 12, 6)),
}

GRAPHITE, SLATE, PORCELAIN, COPPER, COPPER_LIGHT = "#121318", "#2A2D35", "#F2F1EC", "#B8642D", "#E8A06A"


def brackets(v, color="currentColor", sw_scale=1.0):
    p = VARIANTS[v]
    sw, xl, arm, y0, y1, r = p["sw"] * sw_scale, p["xl"], p["arm"], p["y0"], p["y1"], p["r"]
    xr, armr = 100 - xl, 100 - arm
    left = f"M{arm} {y0}H{xl + r}a{r} {r} 0 0 0-{r} {r}V{y1 - r}a{r} {r} 0 0 0 {r} {r}H{arm}"
    right = f"M{armr} {y0}H{xr - r}a{r} {r} 0 0 1 {r} {r}V{y1 - r}a{r} {r} 0 0 1-{r} {r}H{armr}"
    attrs = f'fill="none" stroke="{color}" stroke-width="{sw}" stroke-linecap="round" stroke-linejoin="round"'
    return f'<path d="{left}" {attrs}/><path d="{right}" {attrs}/>'


def bar(v, fill="currentColor", open=False, color="currentColor"):
    x, y, w, h, rx = VARIANTS[v]["bar"]
    if open:
        s = 4
        return (f'<rect x="{x + s/2 + 1}" y="{y + s/2 + 1}" width="{w - s - 2}" height="{h - s - 2}" '
                f'rx="{max(rx - s/2 - 1, 1)}" fill="none" stroke="{color}" stroke-width="{s}"/>')
    return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}"/>'


def mark(v, color="currentColor", barfill=None, open=False, sw_scale=1.0):
    return brackets(v, color, sw_scale) + bar(v, barfill or color, open, color)


def svg(inner, size=None, w=None, h=None, vb="0 0 100 100", extra=""):
    w = w or size
    h = h or size
    dims = f' width="{w}" height="{h}"' if w else ""
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{vb}"{dims} {extra}>{inner}</svg>'


def icon(v, look, uid):
    """App icon tile, viewBox 100. Looks follow macOS 26: default, dark, clear, tinted."""
    g = f"g{uid}"
    defs, tile, edge, br, bf = "", "", "", PORCELAIN, f"url(#{g}b)"
    if look == "default":
        defs = (f'<linearGradient id="{g}t" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#30333C"/>'
                f'<stop offset="1" stop-color="{GRAPHITE}"/></linearGradient>')
        tile, edge = f"url(#{g}t)", 'stroke="#FFFFFF" stroke-opacity="0.10"'
    elif look == "dark":
        defs = (f'<linearGradient id="{g}t" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#16171B"/>'
                f'<stop offset="1" stop-color="#060607"/></linearGradient>')
        tile, edge, br = f"url(#{g}t)", 'stroke="#FFFFFF" stroke-opacity="0.07"', "#D9D7D0"
    elif look == "clear":
        tile, edge, br, bf = "rgba(255,255,255,0.16)", 'stroke="#FFFFFF" stroke-opacity="0.55"', "rgba(255,255,255,0.96)", "rgba(255,255,255,0.62)"
    elif look == "tinted":
        tile, edge, br, bf = "#1C1D21", 'stroke="#FFFFFF" stroke-opacity="0.08"', "#9DB7E8", "#C9D8F5"
    if look in ("default", "dark"):
        hi = "#F2B282" if look == "dark" else COPPER_LIGHT
        lo = "#C86E34" if look == "dark" else COPPER
        defs += (f'<linearGradient id="{g}b" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{hi}"/>'
                 f'<stop offset="1" stop-color="{lo}"/></linearGradient>')
    sheen = ""
    if look == "clear":
        defs += (f'<linearGradient id="{g}s" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#FFFFFF" stop-opacity="0.35"/>'
                 f'<stop offset="0.5" stop-color="#FFFFFF" stop-opacity="0"/></linearGradient>')
        sheen = f'<rect width="100" height="100" rx="22.4" fill="url(#{g}s)"/>'
    inner = (f"<defs>{defs}</defs>"
             f'<rect width="100" height="100" rx="22.4" fill="{tile}"/>{sheen}'
             f'<rect x="0.5" y="0.5" width="99" height="99" rx="21.9" fill="none" {edge}/>'
             f'<g transform="translate(19 19) scale(0.62)">{brackets(v, br)}{bar(v, bf)}</g>')
    return inner

REC = "A2"
SYS = "-apple-system, BlinkMacSystemFont, Geist, 'Helvetica Neue', Arial, sans-serif"

# ---------- banner and social artwork (SVG, user units = CSS px at 1x) ----------

SRC = os.path.join(os.path.dirname(__file__), "..", "src")


def real_panel(x, y, w, theme, uid):
    """The sudo panel as the app draws it: `brand/src/panel-THEME.png`, copied from `hushporter snapshot DIR --demo`
    (brand-sudo-THEME.png, 2x, with 24 pt of clear padding on every side). None when the file is missing."""
    name = f"panel-{theme}.png"
    path = os.path.join(SRC, name)
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        pw, ph = struct.unpack(">II", f.read(24)[16:24])
    pad = 48
    cw, ch = pw - 2 * pad, ph - 2 * pad
    h = w * ch / cw
    return (f'<rect x="{x}" y="{y + 10}" width="{w}" height="{h:.1f}" rx="18" fill="#000" opacity="{0.5 if theme == "dark" else 0.16}" filter="url(#blur{uid})"/>'
            f'<svg x="{x}" y="{y}" width="{w}" height="{h:.1f}" viewBox="{pad} {pad} {cw} {ch}">'
            f'<image href="{name}" width="{pw}" height="{ph}"/></svg>')


def panel(x, y, w, theme, v, uid):
    """Simplified approval panel, a layout stand-in used until `real_panel` has its PNG."""
    real = real_panel(x, y, w, theme, uid)
    if real:
        return real
    dark = theme == "dark"
    bg, fg, sub, card, cline, cancel = (("#2C2D31", "#F2F2F2", "#A3A4A9", "#38393E", "#46474C", "#46474C") if dark else
                                        ("#F7F7F6", "#16171A", "#6B6D73", "#EDEDEB", "#DEDEDB", "#E3E3E1"))
    h = 352
    cx = x + w / 2
    t = (f'<g font-family="{SYS}">'
         f'<rect x="{x}" y="{y + 10}" width="{w}" height="{h}" rx="18" fill="#000" opacity="{0.5 if dark else 0.16}" filter="url(#blur{uid})"/>'
         f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="18" fill="{bg}" stroke="{"#FFFFFF" if dark else "#000000"}" stroke-opacity="{0.10 if dark else 0.06}"/>'
         f'<svg x="{cx - 26}" y="{y + 22}" width="52" height="52" viewBox="0 0 100 100">{icon(v, "default", "p" + uid)}</svg>'
         f'<text x="{cx}" y="{y + 100}" text-anchor="middle" font-size="13.5" font-weight="600" fill="{fg}">Allow Claude to run this</text>'
         f'<text x="{cx}" y="{y + 118}" text-anchor="middle" font-size="13.5" font-weight="600" fill="{fg}">as administrator?</text>'
         f'<text x="{cx}" y="{y + 138}" text-anchor="middle" font-size="10.5" fill="{sub}">Touch ID approves this one command.</text>'
         f'<text x="{cx}" y="{y + 152}" text-anchor="middle" font-size="10.5" fill="{sub}">Your password goes straight to sudo.</text>'
         f'<rect x="{x + 16}" y="{y + 168}" width="{w - 32}" height="92" rx="10" fill="{card}"/>'
         f'<text x="{x + 28}" y="{y + 190}" font-size="10" fill="{sub}">Runs as root</text>'
         f'<text x="{x + 104}" y="{y + 190}" font-size="10" font-family="Geist Mono, ui-monospace, monospace" fill="{fg}">sudo brew services</text>'
         f'<text x="{x + 104}" y="{y + 204}" font-size="10" font-family="Geist Mono, ui-monospace, monospace" fill="{fg}">restart ollama</text>'
         f'<rect x="{x + 28}" y="{y + 216}" width="{w - 56}" height="1" fill="{cline}"/>'
         f'<text x="{x + 28}" y="{y + 240}" font-size="10" fill="{sub}">Requested by</text>'
         f'<circle cx="{x + 109}" cy="{y + 236.5}" r="5" fill="#34C759"/>'
         f'<path d="M{x + 106.6} {y + 236.6}l1.7 1.7 3.1-3.3" fill="none" stroke="#fff" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/>'
         f'<text x="{x + 119}" y="{y + 240}" font-size="10" fill="{fg}">sudo, verified by macOS</text>'
         f'<rect x="{x + 16}" y="{y + 276}" width="{w - 32}" height="28" rx="14" fill="#0A84FF"/>'
         f'<text x="{cx}" y="{y + 294}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#FFFFFF">Allow with Touch ID</text>'
         f'<rect x="{x + 16}" y="{y + 312}" width="{w - 32}" height="28" rx="14" fill="{cancel}"/>'
         f'<text x="{cx}" y="{y + 330}" text-anchor="middle" font-size="11.5" font-weight="500" fill="{fg}">Cancel</text>'
         '</g>')
    return t


def terminal(x, y, w, h):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="#17191E" stroke="#2C2F37"/>'
            + "".join(f'<circle cx="{x + 22 + i * 18}" cy="{y + 22}" r="5.5" fill="#3A3D45"/>' for i in range(3))
            + f'<g font-family="Geist Mono, ui-monospace, monospace" font-size="15">'
            f'<text x="{x + 24}" y="{y + 70}" fill="#ECEBE6"><tspan fill="{COPPER_LIGHT}">›</tspan> hushporter run GITHUB_TOKEN \\</text>'
            f'<text x="{x + 54}" y="{y + 94}" fill="#ECEBE6">-- printenv GITHUB_TOKEN</text>'
            f'<text x="{x + 24}" y="{y + 134}" fill="#6E717A"># what Claude sees</text>'
            f'<rect x="{x + 20}" y="{y + 150}" width="218" height="32" rx="7" fill="#3A2618" stroke="{COPPER}" stroke-opacity="0.7"/>'
            f'<text x="{x + 33}" y="{y + 171}" fill="#F0B98C">[secret GITHUB_TOKEN]</text>'
            f'<text x="{x + 24}" y="{y + 214}" fill="#9EA1A9">The program got the key.</text>'
            f'<text x="{x + 24}" y="{y + 238}" fill="#9EA1A9">Claude got its name.</text></g>')


def banner(theme, v=REC, uid="b"):
    dark = theme == "dark"
    bg0, bg1, word, tag, eyebrow = (("#1D1F25", "#0F1013", PORCELAIN, "#A7A9B0", "#6E717A") if dark else
                                     ("#F6F6F4", "#E7E6E1", "#15171C", "#555961", "#8A8D94"))
    markc, barc = (PORCELAIN, f"url(#cb{uid})") if dark else ("#15171C", f"url(#cb{uid})")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 560" role="img" aria-label="README banner, {theme}">'
            f'<defs><linearGradient id="bg{uid}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{bg0}"/><stop offset="1" stop-color="{bg1}"/></linearGradient>'
            f'<linearGradient id="cb{uid}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{COPPER_LIGHT}"/><stop offset="1" stop-color="{COPPER}"/></linearGradient>'
            f'<filter id="blur{uid}" x="-20%" y="-20%" width="140%" height="140%"><feGaussianBlur stdDeviation="16"/></filter></defs>'
            f'<rect width="1280" height="560" fill="url(#bg{uid})"/>'
            f'<svg x="92" y="164" width="86" height="86" viewBox="0 0 100 100">{brackets(v, markc)}{bar(v, barc)}</svg>'
            f'<text x="194" y="230" font-family="Geist, sans-serif" font-weight="600" font-size="68" fill="{word}" letter-spacing="-2">Hushporter</text>'
            f'<text x="96" y="316" font-family="Geist, sans-serif" font-size="29" fill="{tag}">Your agents use your keys.</text>'
            f'<text x="96" y="354" font-family="Geist, sans-serif" font-size="29" fill="{tag}">They never hold them.</text>'
            f'<text x="97" y="420" font-family="Geist Mono, monospace" font-size="13.5" fill="{eyebrow}" letter-spacing="1.6">FOR CLAUDE CODE, CODEX, CURSOR AND ANY MCP AGENT · MACOS</text>'
            + terminal(622, 112, 380, 262)
            + panel(968, 168, 272, theme, v, uid) + "</svg>")


def social(theme, v=REC, uid="s"):
    dark = theme == "dark"
    bg0, bg1, word, tag = (("#1D1F25", "#0F1013", PORCELAIN, "#A7A9B0") if dark else ("#F6F6F4", "#E7E6E1", "#15171C", "#555961"))
    markc = PORCELAIN if dark else "#15171C"
    chipbg, chipstroke, chiptext = (("#3A2618", COPPER, "#F0B98C") if dark else ("#F3E2D4", COPPER, "#8A4519"))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 640" role="img" aria-label="Social preview, {theme}">'
            f'<defs><linearGradient id="bg{uid}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{bg0}"/><stop offset="1" stop-color="{bg1}"/></linearGradient>'
            f'<linearGradient id="cb{uid}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{COPPER_LIGHT}"/><stop offset="1" stop-color="{COPPER}"/></linearGradient></defs>'
            f'<rect width="1280" height="640" fill="url(#bg{uid})"/>'
            f'<svg x="112" y="150" width="128" height="128" viewBox="0 0 100 100">{brackets(v, markc)}{bar(v, f"url(#cb{uid})")}</svg>'
            f'<text x="266" y="250" font-family="Geist, sans-serif" font-weight="600" font-size="104" fill="{word}" letter-spacing="-3">Hushporter</text>'
            f'<text x="116" y="358" font-family="Geist, sans-serif" font-size="40" fill="{tag}">Your agents use your keys. They never hold them.</text>'
            f'<rect x="112" y="420" width="468" height="70" rx="14" fill="{chipbg}" stroke="{chipstroke}" stroke-opacity="0.7" stroke-width="2"/>'
            f'<text x="138" y="467" font-family="Geist Mono, monospace" font-size="33" fill="{chiptext}">[secret GITHUB_TOKEN]</text>'
            f'<text x="608" y="467" font-family="Geist, sans-serif" font-size="34" fill="{tag}">is all the agent ever sees.</text>'
            "</svg>")

if __name__ == "__main__":
    out = os.path.join(os.path.dirname(__file__), "..", "src")
    files = {
        "mark.svg": svg(mark(REC, "#15171C", COPPER)),
        "mark-on-dark.svg": svg(mark(REC, PORCELAIN, COPPER_LIGHT)),
        # Menu bar: stroke 9, not 11, to sit with SF Symbols (Ivan, 2026-10-28); the app draws the same (Theme.swift).
        "menubar-locked.svg": svg(mark(REC, "#000000", sw_scale=9 / 11), size=18),
        "menubar-unlocked.svg": svg(mark(REC, "#000000", open=True, sw_scale=9 / 11), size=18),
        "banner-dark.svg": banner("dark", uid="d"),
        "banner-light.svg": banner("light", uid="l"),
        "social-preview-dark.svg": social("dark", uid="sd"),
        "social-preview-light.svg": social("light", uid="sl"),
    }
    for look in ("default", "dark", "clear", "tinted"):
        files[f"icon-{look}.svg"] = svg(icon(REC, look, look), size=1024)
    # Icon Composer layers: glyph only on a 1024 canvas; Icon Composer draws the tile, glass and looks.
    g = '<g transform="translate(194.56 194.56) scale(6.3488)">{}</g>'
    files["icon-layer-brackets.svg"] = svg(g.format(brackets(REC, PORCELAIN)), size=1024, vb="0 0 1024 1024")
    files["icon-layer-bar.svg"] = svg(g.format(bar(REC, COPPER)), size=1024, vb="0 0 1024 1024")
    # Pre-macOS 26 .icns master: the 824 px tile on Apple's 1024 grid, with its drop shadow.
    files["icns-1024.svg"] = svg(
        '<defs><filter id="sh" x="-10%" y="-10%" width="120%" height="130%"><feDropShadow dx="0" dy="10" stdDeviation="12" flood-opacity="0.3"/></filter></defs>'
        f'<g filter="url(#sh)"><svg x="100" y="100" width="824" height="824" viewBox="0 0 100 100">{icon(REC, "default", "icns")}</svg></g>',
        size=1024, vb="0 0 1024 1024")
    for name, body in files.items():
        with open(os.path.join(out, name), "w") as f:
            f.write(body + "\n")
    print(f"wrote {len(files)} files to brand/src")
