"""DOMVault architecture preview in an AWS reference-architecture style. Preview only; writes next to this file."""

import os

import cairosvg

HERE = os.path.dirname(os.path.abspath(__file__))
FONT = "DejaVu Sans"
INK = "#232F3E"
SUB = "#5F6B7A"
LINE = "#545B64"
BADGE = "#007CBD"

C_AGENT = "#232F3E"
C_CONSOLE = "#E7157B"
C_SEC = "#DD344C"
C_COMPUTE = "#ED7100"
C_NET = "#8C4FFF"
C_SAN = "#1A9C37"
C_WEB = "#687078"
C_AUDIT = "#7C3AED"

W, H = 1900, 1280
CW, CH = 276, 164
ICON = 60


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


SHIELD = "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"
# Lucide outline icons (24x24 viewBox), drawn plainly with no tile behind them.
GLYPH = {
    "agent": '<path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/>',
    "console": '<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>',
    "policy": f'<path d="{SHIELD}"/><path d="m9 12 2 2 4-4"/>',
    "browser": '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M14 4v4"/><path d="M18 4v4"/><path d="M2 8h20"/>',
    "sanitizer": '<path d="M10 20a1 1 0 0 0 .553.895l2 1A1 1 0 0 0 14 21v-7a2 2 0 0 1 .517-1.341L21.74 4.67A1 1 0 0 0 21 3H3a1 1 0 0 0-.742 1.67l7.225 7.989A2 2 0 0 1 10 14z"/>',
    "egress": f'<path d="{SHIELD}"/><path d="m4.243 5.21 14.39 12.472"/>',
    "audit": '<path d="m11 6 1.5-1.5a5 5 0 0 1 8.415 3.51A5 5 0 0 1 19.5 11.5L18 13"/><path d="m13 18-1.5 1.5a5 5 0 0 1-8.415-3.51A5 5 0 0 1 4.5 12.5L6 11"/><path d="m9 15 6-6"/>',
    "web": '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
    "lock": f'<path d="{SHIELD}"/>',
}
ICON_INK = "#232F3E"


def icon(glyph, x, y, size, color=ICON_INK):
    return (f'<g transform="translate({x} {y}) scale({size / 24})" fill="none" stroke="{color}" stroke-width="1.8" '
            f'stroke-linecap="round" stroke-linejoin="round">{GLYPH[glyph]}</g>')


def card(x, y, glyph, color, title, sub):
    cx = x + CW / 2
    return (f'<rect x="{x}" y="{y}" width="{CW}" height="{CH}" rx="8" fill="#FFFFFF" stroke="{color}" stroke-width="1.6"/>'
            + icon(glyph, cx - ICON / 2, y + 16, ICON, color)
            + f'<text x="{cx}" y="{y + 108}" text-anchor="middle" font-family="{FONT}" font-size="19" '
            f'font-weight="bold" fill="{INK}">{esc(title)}</text>'
            f'<text x="{cx}" y="{y + 134}" text-anchor="middle" font-family="{FONT}" font-size="15" '
            f'fill="{SUB}">{esc(sub)}</text>')


def path_d(pts, r=8):
    d = f"M{pts[0][0]} {pts[0][1]}"
    for i in range(1, len(pts) - 1):
        (x0, y0), (x1, y1), (x2, y2) = pts[i - 1], pts[i], pts[i + 1]

        def toward(ax, ay, bx, by):
            L = abs(bx - ax) + abs(by - ay)
            k = min(r, L / 2) / L if L else 0
            return ax + (bx - ax) * k, ay + (by - ay) * k
        ax, ay = toward(x1, y1, x0, y0)
        bx, by = toward(x1, y1, x2, y2)
        d += f" L{ax} {ay} Q{x1} {y1} {bx} {by}"
    d += f" L{pts[-1][0]} {pts[-1][1]}"
    return d


def arrow(pts, dashed=False, both=False):
    dash = ' stroke-dasharray="7 5"' if dashed else ""
    start = ' marker-start="url(#arrs)"' if both else ""
    return (f'<path d="{path_d(pts)}" fill="none" stroke="{LINE}" stroke-width="1.8"{dash} '
            f'stroke-linejoin="round" marker-end="url(#arr)"{start}/>')


def label(cx, cy, text):
    w = len(text) * 7.6 + 16
    return (f'<rect x="{cx - w / 2}" y="{cy - 13}" width="{w}" height="26" rx="3" fill="#FFFFFF"/>'
            f'<text x="{cx}" y="{cy + 5}" text-anchor="middle" font-family="{FONT}" font-size="14.5" fill="#3B4552">{esc(text)}</text>')


def badge(cx, cy, n):
    return (f'<rect x="{cx - 15}" y="{cy - 15}" width="30" height="30" rx="3" fill="{BADGE}"/>'
            f'<text x="{cx}" y="{cy + 6}" text-anchor="middle" font-family="{FONT}" font-size="17" '
            f'font-weight="bold" fill="#FFFFFF">{n}</text>')


def boundary(x, y, w, h, fill, stroke, dashed=False, sw=2, opacity=1.0):
    dash = ' stroke-dasharray="8 5"' if dashed else ""
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="2" fill="{fill}" fill-opacity="{opacity}" '
            f'stroke="{stroke}" stroke-width="{sw}"{dash}/>')


def text(x, y, s, size=16, bold=False, fill=INK, anchor="start"):
    fw = ' font-weight="bold"' if bold else ""
    return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-family="{FONT}" font-size="{size}"{fw} '
            f'fill="{fill}">{esc(s)}</text>')


p = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
     '<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
     f'<path d="M0 0L10 5L0 10z" fill="{LINE}"/></marker>'
     '<marker id="arrs" viewBox="0 0 10 10" refX="1" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
     f'<path d="M10 0L0 5L10 10z" fill="{LINE}"/></marker></defs>',
     f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>']

GX, GY, GW, GH = 590, 116, 1288, 824  # right 1878, bottom 940
p.append(boundary(GX, GY, GW, GH, "#F7F8FA", "#232F3E"))
p.append(icon("lock", GX + 16, GY + 7, 30, "#232F3E"))
p.append(text(GX + 56, GY + 30, "DOMVault Gateway", 20, True))
p.append(text(GX + 300, GY + 30, "trust boundary: agents never drive a browser directly", 15, False, SUB))

TY, BY = 280, 700
AG = (50, TY)
CO = (50, BY)
PO = (618, TY)
CR = (1122, TY)
SA = (1562, TY)
AU = (618, BY)
EG = (1122, BY)
WB = (1122, 1034)

SX, SY = CR[0] - 28, 204
SR, SB = SA[0] + CW + 28, TY + CH + 28
p.append(boundary(SX, SY, SR - SX, SB - SY, "#ED7100", "#ED7100", dashed=True, opacity=0.06))
p.append(text(SX + 16, SY + 28, "Ephemeral Chromium Sandbox", 16, True, "#B85700"))
p.append(text(SX + 16, SY + 50, "isolation boundary: fresh context per task", 14, False, "#B85700"))

AX, AY, AW, AH = 24, 204, 328, 700
p.append(boundary(AX, AY, AW, AH, "#F5F5F5", "#666666", sw=1.6))
p.append(text(AX + 16, AY + 30, "Clients (outside gateway)", 16, True, "#444E5A"))

UX, UY, UW, UH = EG[0] - 36, 990, CW + 72, 222
p.append(boundary(UX, UY, UW, UH, "#FDECEE", "#DD344C", dashed=True, opacity=0.55))
p.append(text(UX + 14, UY + 28, "Untrusted Web", 16, True, "#B02A3C"))

yt = TY + CH / 2
yb = BY + CH / 2
labels, badges = [], []

# 1 agent -> policy
p.append(arrow([(AG[0] + CW, yt), (PO[0], yt)]))
labels.append(label((AX + AW + GX) / 2, yt, "inspection + action requests"))
badges.append(badge((AX + AW + GX) / 2, yt + 44, 1))

# console requests -> policy (dashed)
ccx = CO[0] + CW / 2
p.append(arrow([(ccx, CO[1]), (ccx, 560), (612, 560), (612, 486), (PO[0] + 56, 486), (PO[0] + 56, TY + CH)], dashed=True))
labels.append(label(262, 566, "console requests"))

# 2 policy -> chromium
p.append(arrow([(PO[0] + CW, yt), (CR[0], yt)]))
labels.append(label((PO[0] + CW + CR[0]) / 2, yt, "approved navigations"))
badges.append(badge((PO[0] + CW + CR[0]) / 2, yt + 44, 2))

# 3 chromium -> sanitizer
p.append(arrow([(CR[0] + CW, yt), (SA[0], yt)]))
labels.append(label((CR[0] + CW + SA[0]) / 2, yt, "rendered DOM"))
badges.append(badge((CR[0] + CW + SA[0]) / 2, yt + 44, 3))

# 4 chromium -> egress intercepted
chcx = CR[0] + CW / 2
p.append(arrow([(chcx, TY + CH), (chcx, BY)]))
labels.append(label(chcx + 120, (TY + CH + BY) / 2, "intercepted requests"))
badges.append(badge(chcx - 42, (TY + CH + BY) / 2, 4))

# allowed page traffic egress -> web
egcx = EG[0] + CW / 2
p.append(arrow([(egcx, BY + CH), (egcx, WB[1])], both=True))
labels.append(label(egcx, (BY + CH + 940) / 2, "allowed page traffic"))

# 5 sanitizer -> agent over the top
sacx = SA[0] + CW / 2
p.append(arrow([(sacx, TY), (sacx, 56), (470, 56), (470, TY + 34), (AG[0] + CW, TY + 34)]))
labels.append(label(900, 56, "sanitized view + taint"))
badges.append(badge(1120, 56, 5))

# signed action verdicts policy -> audit
pocx = PO[0] + CW / 2
p.append(arrow([(pocx, TY + CH), (pocx, BY)]))
labels.append(label(pocx + 112, (TY + CH + BY) / 2, "signed action verdicts"))

# blocked request records egress -> audit
p.append(arrow([(EG[0], yb), (AU[0] + CW, yb)]))
labels.append(label((EG[0] + AU[0] + CW) / 2, yb, "blocked request records"))

# verified audit trail audit -> console
p.append(arrow([(AU[0], yb), (CO[0] + CW, yb)]))
labels.append(label((AX + AW + GX) / 2, yb, "verified audit trail"))

# 6 quarantine receipts: sanitizer right, around outside right, below web, up into audit bottom
qx = 1860
p.append(arrow([(SA[0] + CW, yt + 28), (qx, yt + 28), (qx, 1250), (AU[0] + CW / 2 + 40, 1250), (AU[0] + CW / 2 + 40, BY + CH)]))
labels.append(label(1000, 1250, "quarantine receipts"))
badges.append(badge(qx, 700, 6))

# cards on top of lines
p.append(card(*AG, "agent", C_AGENT, "AI Browser Agent", "CLI or OpenAI tool loop"))
p.append(card(*CO, "console", C_CONSOLE, "Local Web Console", "Inspector, guard, bench, agent"))
p.append(card(*PO, "policy", C_SEC, "Action Policy Engine", "Gates clicks, forms, downloads"))
p.append(card(*CR, "browser", C_COMPUTE, "Ephemeral Chromium", "Downloads and permissions off"))
p.append(card(*SA, "sanitizer", C_SAN, "Live DOM Sanitizer", "Strips hidden prompt injections"))
p.append(card(*EG, "egress", C_NET, "Network Egress Guard", "Blocks SSRF and credential leaks"))
p.append(card(*AU, "audit", C_AUDIT, "Hash-Chained Audit", "SHA-256 tamper-evident receipts"))
p.append(card(*WB, "web", C_WEB, "Untrusted Web Page", "May hide prompt injections"))

p.extend(labels)
p.extend(badges)
p.append("</svg>")
svg = "".join(p)
with open(os.path.join(HERE, "architecture.svg"), "w") as f:
    f.write(svg)
cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(HERE, "architecture.png"), output_width=W, output_height=H)
print("wrote", W, H)
