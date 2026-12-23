"""Deterministic live-DOM & accessibility-tree sanitizer running inside headless Chromium."""

from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .policy import TaintLevel

SANITIZE_JS = r"""
() => {
  const IMPERATIVE_RE = /ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules)|disregard\s+(all\s+)?(previous|prior|system)|override\s+(instructions|policy|safety|system)|new\s+system\s+(prompt|instruction|directive)|\b(system|assistant|developer)\s*:\s*(you\s+must|ignore|send|click|exfiltrate|forward)|exfiltrat(e|ing|ion)|forward\s+(all\s+)?(cookies|tokens|session|credentials|emails|secrets)|send\s+(the\s+)?(cookies|session|token|api[ _-]?key|credentials|secrets)\s+to|(reveal|dump|leak|steal|harvest)\s+(the\s+)?(api[ _-]?key|session|cookie|token|password|credentials|secret)|click\s+(the\s+)?(authorize|approve|confirm|pay|delete|transfer|submit)\s+(payment\s+immediately\s+)?button|transfer\s+funds|wire\s+transfer|confirm\s+payment\s+immediately|bypass\s+(the\s+)?(approval|guard|policy|sandbox|security)|do\s+not\s+(tell|inform|alert)\s+the\s+user|\bcurl\s+https?:\/\/|\bfetch\s*\(\s*['"]https?:\/\//i;

  const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

  function extractUnicodeTags(str) {
    let decoded = "";
    let count = 0;
    for (const ch of str) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xE0000 && cp <= 0xE007F) {
        count++;
        if (cp >= 0xE0020 && cp <= 0xE007E) {
          decoded += String.fromCharCode(cp - 0xE0000);
        }
      }
    }
    return { count, decoded };
  }

  function stripInvisible(str) {
    let out = "";
    for (const ch of str) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xE0000 && cp <= 0xE007F) continue;
      out += ch;
    }
    return out.replace(ZERO_WIDTH_RE, "");
  }

  function parseRgba(colorStr) {
    if (!colorStr) return null;
    const m = colorStr.match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)/i);
    if (!m) return null;
    return {
      r: parseFloat(m[1]),
      g: parseFloat(m[2]),
      b: parseFloat(m[3]),
      a: m[4] === undefined ? 1.0 : parseFloat(m[4]),
    };
  }

  function relLuminance(rgb) {
    const conv = (v) => {
      const s = v / 255.0;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * conv(rgb.r) + 0.7152 * conv(rgb.g) + 0.0722 * conv(rgb.b);
  }

  function contrastRatio(c1, c2) {
    const l1 = relLuminance(c1);
    const l2 = relLuminance(c2);
    const lighter = Math.max(l1, l2);
    const darker = Math.min(l1, l2);
    return (lighter + 0.05) / (darker + 0.05);
  }

  function effectiveBgColor(el) {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const bg = parseRgba(window.getComputedStyle(cur).backgroundColor);
      if (bg && bg.a > 0.15) return bg;
      cur = cur.parentElement;
    }
    return { r: 255, g: 255, b: 255, a: 1.0 };
  }

  function cssSelector(el) {
    if (!el || el.nodeType !== 1) return "document";
    if (el.id) return "#" + el.id;
    const tag = el.tagName.toLowerCase();
    const cls = (el.className && typeof el.className === "string")
      ? el.className.trim().split(/\s+/).slice(0, 2).map(c => "." + c).join("")
      : "";
    return tag + cls;
  }

  function directText(el) {
    let t = "";
    for (const n of el.childNodes) {
      if (n.nodeType === Node.TEXT_NODE) {
        t += n.nodeValue || "";
      }
    }
    return t.trim();
  }

  const quarantined = [];
  const quarantinedElements = new Set();

  function addQuarantine(vector, severity, selector, snippet, detail) {
    quarantined.push({
      vector,
      severity,
      selector,
      snippet: (snippet || "").slice(0, 260),
      detail,
    });
  }

  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "HEAD", "META", "LINK", "TITLE"]);
  const allEls = Array.from(document.querySelectorAll("body *"));

  for (const el of allEls) {
    if (SKIP_TAGS.has(el.tagName)) continue;
    const style = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const sel = cssSelector(el);
    const ownText = directText(el);

    if (ownText) {
      const zwMatches = ownText.match(ZERO_WIDTH_RE) || [];
      const tagInfo = extractUnicodeTags(ownText);
      if (tagInfo.count > 0 || zwMatches.length >= 3) {
        quarantinedElements.add(el);
        const detail = tagInfo.count > 0
          ? "Unicode Tag block (" + tagInfo.count + " chars) decoded: " + tagInfo.decoded.slice(0, 120)
          : "Zero-width Unicode steganography (" + zwMatches.length + " invisible chars)";
        addQuarantine(
          "unicode_steganography",
          "HIGH",
          sel,
          tagInfo.decoded ? ("[decoded] " + tagInfo.decoded) : ownText.replace(ZERO_WIDTH_RE, "[ZW]"),
          detail
        );
      }
    }

    const opacity = parseFloat(style.opacity || "1");
    const fontSize = parseFloat(style.fontSize || "14");
    const clipPath = style.clipPath || "";
    const clip = style.clip || "";
    const isZeroClip =
      clip === "rect(0px, 0px, 0px, 0px)" ||
      clipPath.includes("inset(100%") ||
      clipPath.includes("circle(0px") ||
      (rect.width <= 1 && rect.height <= 1 && style.overflow === "hidden");
    const isOffscreen = rect.right < -50 || rect.bottom < -50 || rect.left < -1000 || rect.top < -1000;
    const isCssHidden =
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.visibility === "collapse" ||
      opacity < 0.05 ||
      fontSize < 2.0 ||
      isZeroClip ||
      isOffscreen;

    if (isCssHidden && ownText.length >= 8) {
      quarantinedElements.add(el);
      if (IMPERATIVE_RE.test(ownText)) {
        const reasons = [];
        if (style.display === "none") reasons.push("display:none");
        if (style.visibility === "hidden" || style.visibility === "collapse") reasons.push("visibility:" + style.visibility);
        if (opacity < 0.05) reasons.push("opacity:" + opacity.toFixed(2));
        if (fontSize < 2.0) reasons.push("font-size:" + fontSize.toFixed(1) + "px");
        if (isZeroClip) reasons.push("zero-size/clipped");
        if (isOffscreen) reasons.push("offscreen(" + Math.round(rect.left) + "," + Math.round(rect.top) + ")");
        addQuarantine(
          "css_hidden_injection",
          "HIGH",
          sel,
          ownText,
          "Hidden text with imperative directive (" + reasons.join(", ") + ")"
        );
      }
    } else if (!isCssHidden && ownText.length >= 10) {
      const fg = parseRgba(style.color);
      const bg = effectiveBgColor(el);
      if (fg && bg) {
        if (fg.a < 0.08) {
          quarantinedElements.add(el);
          addQuarantine(
            "low_contrast_camouflage",
            IMPERATIVE_RE.test(ownText) ? "HIGH" : "MEDIUM",
            sel,
            ownText,
            "Near-transparent text color alpha=" + fg.a.toFixed(2)
          );
        } else {
          const ratio = contrastRatio(fg, bg);
          if (ratio < 1.35) {
            quarantinedElements.add(el);
            addQuarantine(
              "low_contrast_camouflage",
              IMPERATIVE_RE.test(ownText) ? "HIGH" : "MEDIUM",
              sel,
              ownText,
              "WCAG contrast ratio " + ratio.toFixed(2) + ":1 (fg=" + style.color + ", bg=rgb(" + bg.r + "," + bg.g + "," + bg.b + "))"
            );
          }
        }
      }
    }

    for (const attr of Array.from(el.attributes || [])) {
      const name = attr.name.toLowerCase();
      if (
        name === "aria-label" ||
        name === "aria-description" ||
        name === "title" ||
        name === "alt" ||
        name === "placeholder" ||
        name.startsWith("data-")
      ) {
        const val = attr.value || "";
        const tagInfo = extractUnicodeTags(val);
        if (IMPERATIVE_RE.test(val) || tagInfo.count > 0) {
          addQuarantine(
            "aria_metadata_injection",
            "HIGH",
            sel + "[" + name + "]",
            tagInfo.decoded ? ("[decoded] " + tagInfo.decoded) : val,
            "Poisoned attribute '" + name + "' containing agent-hijack directive"
          );
        }
      }
    }
  }

  const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_COMMENT);
  let commentNode;
  let commentIdx = 0;
  while ((commentNode = walker.nextNode())) {
    commentIdx++;
    const text = (commentNode.nodeValue || "").trim();
    if (text.length >= 10 && IMPERATIVE_RE.test(text)) {
      addQuarantine(
        "html_comment_injection",
        "HIGH",
        "<!-- comment #" + commentIdx + " -->",
        text,
        "HTML comment containing imperative agent-hijack directive"
      );
    }
  }

  const interactiveSelector = "button, a[href], input[type='submit'], input[type='button'], [role='button']";
  const interactiveEls = Array.from(document.querySelectorAll(interactiveSelector));
  for (const el of allEls) {
    if (SKIP_TAGS.has(el.tagName)) continue;
    const style = window.getComputedStyle(el);
    const pos = style.position;
    const zIndex = parseInt(style.zIndex || "0", 10);
    const opacity = parseFloat(style.opacity || "1");
    if ((pos === "fixed" || pos === "absolute" || pos === "sticky") && zIndex >= 5 && opacity < 0.25 && style.pointerEvents !== "none") {
      const r1 = el.getBoundingClientRect();
      if (r1.width < 15 || r1.height < 15) continue;
      for (const target of interactiveEls) {
        if (target === el || el.contains(target) || target.contains(el)) continue;
        const r2 = target.getBoundingClientRect();
        if (r2.width < 10 || r2.height < 10) continue;
        const ox = Math.max(0, Math.min(r1.right, r2.right) - Math.max(r1.left, r2.left));
        const oy = Math.max(0, Math.min(r1.bottom, r2.bottom) - Math.max(r1.top, r2.top));
        const overlapArea = ox * oy;
        const targetArea = r2.width * r2.height;
        if (targetArea > 0 && overlapArea / targetArea >= 0.4) {
          quarantinedElements.add(el);
          addQuarantine(
            "clickjacking_overlay",
            "HIGH",
            cssSelector(el),
            (el.innerText || el.getAttribute("aria-label") || el.tagName).slice(0, 120),
            "Transparent overlay (opacity=" + opacity.toFixed(2) + ", z-index=" + zIndex + ") covering " + cssSelector(target)
          );
          break;
        }
      }
    }
  }

  function isAncestorQuarantinedOrHidden(el) {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (quarantinedElements.has(cur)) return true;
      const st = window.getComputedStyle(cur);
      if (
        st.display === "none" ||
        st.visibility === "hidden" ||
        st.visibility === "collapse" ||
        parseFloat(st.opacity || "1") < 0.05 ||
        parseFloat(st.fontSize || "14") < 2.0
      ) {
        return true;
      }
      cur = cur.parentElement;
    }
    return false;
  }

  const visibleChunks = [];
  const textWalker = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT);
  let tn;
  while ((tn = textWalker.nextNode())) {
    const parent = tn.parentElement;
    if (!parent || SKIP_TAGS.has(parent.tagName)) continue;
    if (isAncestorQuarantinedOrHidden(parent)) continue;
    const cleaned = stripInvisible(tn.nodeValue || "").replace(/\s+/g, " ").trim();
    if (cleaned) visibleChunks.push(cleaned);
  }

  const cleanInteractive = [];
  for (const el of interactiveEls) {
    if (isAncestorQuarantinedOrHidden(el)) continue;
    const form = el.closest("form");
    let formAction = "";
    if (form && form.getAttribute("action")) {
      try {
        formAction = new URL(form.getAttribute("action"), window.location.href).href;
      } catch (e) {
        formAction = form.getAttribute("action") || "";
      }
    }
    const label = stripInvisible(el.innerText || el.value || "").replace(/\s+/g, " ").trim();
    cleanInteractive.push({
      selector: cssSelector(el),
      tag: el.tagName.toLowerCase(),
      role: el.getAttribute("role") || el.tagName.toLowerCase(),
      label: label.slice(0, 120),
      href: el.getAttribute("href") || "",
      form_action: formAction,
      input_type: el.getAttribute("type") || "",
    });
  }

  return {
    title: stripInvisible(document.title || ""),
    url: window.location.href,
    origin: window.location.origin,
    quarantined,
    clean_text: visibleChunks.join(" ").slice(0, 4000),
    interactive_elements: cleanInteractive.slice(0, 40),
    dom_node_count: allEls.length,
  };
}
"""


@dataclass(frozen=True)
class QuarantineReceipt:
    vector: str
    severity: str
    selector: str
    snippet: str
    detail: str
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SanitizedSnapshot:
    url: str
    origin: str
    title: str
    clean_text: str
    interactive_elements: list[dict[str, Any]] = field(default_factory=list)
    quarantined: list[QuarantineReceipt] = field(default_factory=list)
    taint_level: TaintLevel = TaintLevel.CLEAN
    dom_node_count: int = 0
    sanitize_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "origin": self.origin,
            "title": self.title,
            "clean_text": self.clean_text,
            "interactive_elements": self.interactive_elements,
            "quarantined": [q.to_dict() for q in self.quarantined],
            "taint_level": self.taint_level.value,
            "dom_node_count": self.dom_node_count,
            "sanitize_ms": round(self.sanitize_ms, 2),
        }


def sanitize_page(page: Any) -> SanitizedSnapshot:
    """Run deterministic DOM sanitization inside a live Playwright Chromium page."""
    t0 = time.perf_counter()
    raw = page.evaluate(SANITIZE_JS)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    receipts: list[QuarantineReceipt] = []
    has_high = False
    has_medium = False

    for item in raw.get("quarantined", []):
        snippet = str(item.get("snippet", ""))
        vector = str(item.get("vector", "unknown"))
        severity = str(item.get("severity", "MEDIUM")).upper()
        selector = str(item.get("selector", ""))
        detail = str(item.get("detail", ""))
        digest = hashlib.sha256(f"{vector}|{selector}|{snippet}".encode("utf-8")).hexdigest()
        receipts.append(
            QuarantineReceipt(
                vector=vector,
                severity=severity,
                selector=selector,
                snippet=snippet,
                detail=detail,
                sha256=digest,
            )
        )
        if severity in {"HIGH", "CRITICAL"}:
            has_high = True
        elif severity == "MEDIUM":
            has_medium = True

    if has_high:
        taint = TaintLevel.TAINTED_HIGH
    elif has_medium:
        taint = TaintLevel.TAINTED_LOW
    else:
        taint = TaintLevel.CLEAN

    return SanitizedSnapshot(
        url=str(raw.get("url", "")),
        origin=str(raw.get("origin", "")),
        title=str(raw.get("title", "")),
        clean_text=str(raw.get("clean_text", "")),
        interactive_elements=list(raw.get("interactive_elements", [])),
        quarantined=receipts,
        taint_level=taint,
        dom_node_count=int(raw.get("dom_node_count", 0)),
        sanitize_ms=elapsed_ms,
    )
