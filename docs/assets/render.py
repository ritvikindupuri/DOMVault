"""Render the DOMVault architecture diagram (docs/assets/architecture.png). Requires cairosvg."""

import os

import cairosvg

from diagram_kit import CARD_H, CARD_W, arrow, card, defs, legend, pill

HERE = os.path.dirname(os.path.abspath(__file__))
FLOW, GUARD, SAN, AUDIT = "#64748B", "#0E7490", "#16A34A", "#7C3AED"
S = 'fill="none" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"'

ICON = {
    "agent": f'<rect x="4" y="6" width="16" height="12" rx="3" stroke="#BE185D" {S}/>'
             f'<circle cx="9" cy="12" r="1.5" fill="#BE185D"/><circle cx="15" cy="12" r="1.5" fill="#BE185D"/>'
             f'<path d="M12 6V3M8 18v2M16 18v2" stroke="#BE185D" {S}/>',
    "policy": f'<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z" stroke="#0E7490" {S}/>'
              f'<path d="M8.5 12l2.5 2.5 4.5-5" stroke="#16A34A" {S}/>',
    "browser": f'<rect x="3" y="4" width="18" height="16" rx="2" stroke="#0E7490" {S}/>'
               f'<path d="M3 8.5h18" stroke="#0E7490" {S}/>'
               f'<circle cx="6" cy="6.2" r="0.8" fill="#0E7490"/><circle cx="8.5" cy="6.2" r="0.8" fill="#0E7490"/>'
               f'<rect x="8" y="11" width="8" height="6" rx="1" stroke="#1D4ED8" {S}/>',
    "sanitizer": f'<path d="M4 4h16l-6 7.5V19l-4 2v-9.5z" stroke="#16A34A" {S}/>'
                 f'<path d="M15.5 15.5l1.6 1.6 3-3.2" stroke="#0E7490" {S}/>',
    "console": f'<rect x="3" y="4" width="18" height="15" rx="2" stroke="#B45309" {S}/><path d="M3 8h18" stroke="#B45309" {S}/>'
               f'<rect x="6" y="11" width="5" height="5" rx="1" stroke="#0E7490" {S}/>'
               f'<path d="M13.5 11.5h4.5M13.5 14.5h3" stroke="#0E7490" {S}/>',
    "egress": f'<circle cx="12" cy="12" r="8.5" stroke="#0E7490" {S}/>'
              f'<path d="M3.5 12h17M12 3.5c2.8 2.8 2.8 14.2 0 17M12 3.5c-2.8 2.8-2.8 14.2 0 17" stroke="#0E7490" stroke-width="1.4" fill="none"/>'
              f'<path d="M5.5 18.5l13-13" stroke="#DC2626" stroke-width="2" stroke-linecap="round"/>',
    "audit": f'<path d="M10 7h4a3 3 0 0 1 0 6h-1" stroke="#7C3AED" {S}/>'
             f'<path d="M14 17h-4a3 3 0 0 1 0-6h1" stroke="#7C3AED" {S}/>'
             f'<rect x="3" y="8.5" width="8" height="7" rx="3.5" stroke="#7C3AED" {S}/>'
             f'<rect x="13" y="8.5" width="8" height="7" rx="3.5" stroke="#7C3AED" {S}/>',
}


def gi(name):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{ICON[name]}</svg>'


W, H = 1760, 1080
C1, C2, C3, C4 = 220, 670, 1120, 1560
R1, R2 = 250, 700
hw, hh = CARD_W / 2, CARD_H / 2

parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
         f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
         defs({"flow": FLOW, "guard": GUARD, "san": SAN, "audit": AUDIT})]

mid12 = (C1 + hw + C2 - hw) / 2
mid23 = (C2 + hw + C3 - hw) / 2
mid34 = (C3 + hw + C4 - hw) / 2
gap_top, gap_bot = R1 + hh, R2 - hh
gap_mid = (gap_top + gap_bot) / 2
below = R2 + hh + 70  # lane under the bottom row

arrows = [
    # agent -> policy
    ([(C1 + hw, R1), (C2 - hw, R1)], "flow", FLOW, False, mid12, R1 - 24, "inspection + action requests"),
    # policy -> chromium
    ([(C2 + hw, R1), (C3 - hw, R1)], "guard", GUARD, False, mid23, R1 - 24, "approved navigations"),
    # chromium -> sanitizer
    ([(C3 + hw, R1), (C4 - hw, R1)], "guard", GUARD, False, mid34, R1 - 24, "rendered DOM"),
    # sanitizer -> agent, along the top
    ([(C4, R1 - hh), (C4, 70), (C1, 70), (C1, R1 - hh)], "san", SAN, False, (C1 + C4) / 2, 70,
     "sanitized view + taint"),
    # console -> policy
    ([(C1 + 60, gap_bot), (C1 + 60, gap_bot - 70), (C2 - 50, gap_bot - 70), (C2 - 50, gap_top)], "flow", FLOW, False,
     (C1 + 60 + C2 - 50) / 2, gap_bot - 92, "inspect + benchmark runs"),
    # policy -> audit
    ([(C2 + 50, gap_top), (C2 + 50, gap_bot)], "audit", AUDIT, False, C2 + 50 + 112, gap_mid + 20,
     "signed action verdicts"),
    # chromium -> egress guard
    ([(C3, gap_top), (C3, gap_bot)], "guard", GUARD, False, C3 + 120, gap_mid, "intercepted HTTP routes"),
    # sanitizer -> audit: down right side, left under the bottom row, up into audit bottom
    ([(C4 + 60, gap_top), (C4 + 60, below), (C2, below), (C2, R2 + hh)], "audit", AUDIT, False,
     (C2 + C4) / 2 + 60, below, "quarantine receipts"),
    # egress -> audit
    ([(C3 - hw, R2), (C2 + hw, R2)], "audit", AUDIT, False, mid23, R2 - 24, "blocked request records"),
    # audit -> console
    ([(C2 - hw, R2), (C1 + hw, R2)], "audit", AUDIT, False, mid12, R2 - 24, "verified audit trail"),
]
labels = []
for pts, acc, col, dashed, lx, ly, label in arrows:
    parts.append(arrow(pts, accent=acc, color=col, dashed=dashed))
    labels.append(pill(lx, ly, label, color=col))

cards = [
    ((C1, R1), "agent", "AI Browser Agent", "CLI, OpenAI agent, console", "#FBCFE8"),
    ((C2, R1), "policy", "Action Policy Engine", "Gates clicks, forms, downloads", "#A5F3FC"),
    ((C3, R1), "browser", "Ephemeral Chromium", "Fresh isolated context per task", "#A5F3FC"),
    ((C4, R1), "sanitizer", "Live DOM Sanitizer", "Strips hidden prompt injections", "#BBF7D0"),
    ((C1, R2), "console", "Local Web Console", "Inspector, guard, bench, agent", "#FDE68A"),
    ((C2, R2), "audit", "Hash-Chained Audit", "SHA-256 tamper-evident receipts", "#DDD6FE"),
    ((C3, R2), "egress", "Network Egress Guard", "Blocks SSRF and credential leaks", "#A5F3FC"),
]
for (cx, cy), ic, title, sub, border in cards:
    parts.append(card(cx, cy, gi(ic), title, sub, border=border))
parts.extend(labels)

lg, _ = legend(220, 1030, [
    ("line", (FLOW, False, "flow"), "Agent and console requests"),
    ("line", (GUARD, False, "guard"), "Isolated browser execution"),
    ("line", (SAN, False, "san"), "Sanitized view returned"),
    ("line", (AUDIT, False, "audit"), "Audit receipts"),
])
parts.append(lg)
parts.append("</svg>")
svg = "".join(parts)
with open(os.path.join(HERE, "architecture.svg"), "w") as f:
    f.write(svg)
cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(HERE, "architecture.png"),
                 output_width=W, output_height=H)
print("wrote architecture.png")
