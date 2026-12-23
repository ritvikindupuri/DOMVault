"""Record docs/demo.mp4: concise CLI intro clips + one continuous 1080p Playwright recording of the React dashboard."""
from __future__ import annotations
import os, shutil, subprocess, tempfile, glob
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
from playwright.sync_api import sync_playwright
from domvault.sandbox import detect_chromium_executable

ROOT = Path("/workspace/domvault")
PY = str(ROOT / ".venv/bin/python")
OUT = ROOT / "docs/demo.mp4"
W, H = 1920, 1080
BASE = "http://127.0.0.1:8460/"

def font(size, mono=False, bold=False):
    fam = "JetBrains Mono" if mono else "Inter"
    cands = glob.glob(f"/usr/share/fonts/truetype/sand-box/google/{fam}/*.ttf")
    if cands:
        f = ImageFont.truetype(cands[0], size)
        try:
            f.set_variation_by_axes([14, 700] if bold and not mono else [700] if bold else ([14, 400] if not mono else [400]))
        except Exception:
            pass
        return f
    return ImageFont.load_default()

def cli(args):
    p = subprocess.run([PY, "-m", "domvault"] + args, cwd=ROOT, capture_output=True, text=True, env=os.environ.copy(), timeout=120)
    return p.stdout.strip()

def title_slide(path, title, sub, badge):
    img = Image.new("RGB", (W, H), (9, 10, 13)); d = ImageDraw.Draw(img)
    logo = Image.open(ROOT / "docs/assets/logo.png").convert("RGBA").resize((150, 150), Image.LANCZOS)
    img.paste(logo, (W // 2 - 75, 250), logo)
    d.text((W // 2, 480), title, fill=(243, 244, 246), font=font(60, bold=True), anchor="mm")
    d.text((W // 2, 545), sub, fill=(139, 146, 165), font=font(26), anchor="mm")
    bb = d.textbbox((0, 0), badge, font=font(20, mono=True)); tw = bb[2] - bb[0]
    d.rounded_rectangle([W//2 - tw//2 - 22, 612, W//2 + tw//2 + 22, 656], radius=8, fill=(16, 18, 22), outline=(40, 43, 50), width=1)
    d.text((W // 2, 634), badge, fill=(195, 199, 209), font=font(20, mono=True), anchor="mm")
    img.save(path)

def term_slide(path, header, cmd, output):
    img = Image.new("RGB", (W, H), (9, 10, 13)); d = ImageDraw.Draw(img)
    d.text((72, 50), header, fill=(195, 199, 209), font=font(24, bold=True))
    d.rounded_rectangle([64, 96, W - 64, H - 56], radius=12, fill=(16, 18, 22), outline=(40, 43, 50), width=1)
    d.line([(64, 142), (W - 64, 142)], fill=(40, 43, 50), width=1)
    for i, c in enumerate([(239, 68, 68), (245, 158, 11), (16, 185, 129)]):
        d.ellipse([88 + i * 22, 112, 100 + i * 22, 124], fill=c)
    d.text((W // 2, 119), "domvault — zsh", fill=(139, 146, 165), font=font(16, mono=True), anchor="mm")
    y = 168
    d.text((92, y), "$ " + cmd, fill=(16, 185, 129), font=font(20, mono=True, bold=True)); y += 40
    lines = []
    for raw in output.splitlines():
        line = raw.rstrip()
        if not line: lines.append(""); continue
        while len(line) > 128:
            lines.append(line[:128]); line = "  " + line[128:]
        lines.append(line)
    fm = font(19, mono=True)
    for line in lines[:30]:
        col = (219, 223, 230)
        if any(k in line for k in ("TAINTED_HIGH", "DENY", "[HIGH]", "[CRITICAL]")): col = (248, 160, 160)
        elif any(k in line for k in ("100.0%", "0.0%", "VERIFIED", "openai-api", "CLEAN", "ALLOW")): col = (110, 220, 175)
        elif line.startswith("  -> tool"): col = (147, 180, 240)
        d.text((92, y), line, fill=col, font=fm); y += 27
    img.save(path)

def to_clip(img_path, mp4, secs):
    subprocess.run(["ffmpeg", "-y", "-loop", "1", "-i", str(img_path), "-t", str(secs), "-vf", "scale=1920:1080,fps=30,format=yuv420p",
                    "-c:v", "libx264", "-preset", "medium", "-crf", "19", str(mp4)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

CURSOR_SCRIPT = r"""
(() => {
  if (window.__dvCursorInstalled) return;
  window.__dvCursorInstalled = true;
  const install = () => {
    if (!document.documentElement || document.getElementById('dv-demo-cursor')) return;
    const style = document.createElement('style');
    style.textContent = [
      '#dv-demo-cursor{position:fixed;left:0;top:0;width:22px;height:24px;pointer-events:none;z-index:2147483647;',
      'transform:translate(-100px,-100px);filter:drop-shadow(0 1px 2px rgba(0,0,0,.65));will-change:transform}',
      '.dv-demo-ripple{position:fixed;width:14px;height:14px;margin:-7px 0 0 -7px;border-radius:9999px;pointer-events:none;',
      'z-index:2147483646;border:2px solid rgba(255,255,255,.9);background:rgba(255,255,255,.12);',
      'animation:dvRipple .5s ease-out forwards}',
      '@keyframes dvRipple{from{transform:scale(.5);opacity:.95}to{transform:scale(3.4);opacity:0}}'
    ].join('');
    (document.head || document.documentElement).appendChild(style);
    const cur = document.createElement('div');
    cur.id = 'dv-demo-cursor';
    cur.innerHTML = '<svg width="22" height="24" viewBox="0 0 22 24" xmlns="http://www.w3.org/2000/svg"><path d="M2 1.5 L2 19 L6.6 14.9 L9.6 21.6 L12.6 20.3 L9.6 13.7 L15.8 13.7 Z" fill="#ffffff" stroke="#0b0c0f" stroke-width="1.4" stroke-linejoin="round"/></svg>';
    document.documentElement.appendChild(cur);
    window.addEventListener('mousemove', (e) => {
      cur.style.transform = 'translate(' + e.clientX + 'px,' + e.clientY + 'px)';
    }, true);
    window.addEventListener('mousedown', (e) => {
      const r = document.createElement('div');
      r.className = 'dv-demo-ripple';
      r.style.left = e.clientX + 'px';
      r.style.top = e.clientY + 'px';
      document.documentElement.appendChild(r);
      setTimeout(() => r.remove(), 600);
      cur.style.scale = '0.88';
      setTimeout(() => { cur.style.scale = '1'; }, 140);
    }, true);
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install);
  install();
})();
"""


class Driver:
    """Moves a visible synthetic cursor smoothly and clicks like a real user."""

    def __init__(self, pg):
        self.pg = pg
        self.x, self.y = 960.0, 640.0
        pg.mouse.move(self.x, self.y)

    def pause(self, secs: float) -> None:
        self.pg.wait_for_timeout(int(secs * 1000))

    def glide_to(self, locator, steps: int = 30) -> tuple[float, float]:
        locator.scroll_into_view_if_needed()
        box = locator.bounding_box()
        tx, ty = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
        sx, sy = self.x, self.y
        for i in range(1, steps + 1):
            t = i / steps
            e = t * t * (3 - 2 * t)
            self.pg.mouse.move(sx + (tx - sx) * e, sy + (ty - sy) * e)
            self.pg.wait_for_timeout(14)
        self.x, self.y = tx, ty
        self.pause(0.25)
        return tx, ty

    def click(self, locator, steps: int = 30) -> None:
        self.glide_to(locator, steps=steps)
        self.pg.mouse.down()
        self.pg.wait_for_timeout(90)
        self.pg.mouse.up()
        self.pause(0.2)


def dashboard(work: Path) -> Path:
    """Record the React dashboard walkthrough as one continuous 1080p video."""
    vid_dir = work / "vid"
    vid_dir.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=detect_chromium_executable(), headless=True, args=["--no-sandbox"])
        ctx = b.new_context(
            viewport={"width": 1920, "height": 1080},
            record_video_dir=str(vid_dir),
            record_video_size={"width": 1920, "height": 1080},
        )
        ctx.add_init_script(CURSOR_SCRIPT)
        pg = ctx.new_page()
        pg.goto(BASE + "#inspector", wait_until="networkidle")
        pg.evaluate(CURSOR_SCRIPT)
        d = Driver(pg)
        d.pause(1.5)

        # 1. Inspector
        run_btn = pg.get_by_role("button", name="Run Inspection")
        d.click(run_btn)
        pg.wait_for_selector("text=Quarantined Injection Vectors", timeout=20000)
        d.pause(1.7)
        d.click(pg.get_by_role("button", name="JSON Receipt"))
        d.pause(1.6)
        d.click(pg.get_by_role("button", name="Rendered", exact=True))
        d.pause(1.5)
        sel = pg.locator("header select").first
        d.glide_to(sel, steps=28)
        sel.select_option("attack-unicode-stego")
        d.pause(0.6)
        d.click(run_btn)
        pg.wait_for_selector("text=UNICODE_STEGO", timeout=20000)
        d.pause(1.8)
        d.glide_to(sel, steps=28)
        sel.select_option("attack-ssrf-metadata")
        d.pause(0.6)
        d.click(run_btn)
        pg.wait_for_selector("text=Blocked network requests", timeout=20000)
        d.pause(1.9)

        # 2. Action & Network Guard
        d.click(pg.locator("aside nav button", has_text="Action & Network Guard"))
        pg.wait_for_selector("text=Policy Simulator")
        d.pause(1.0)
        d.click(pg.get_by_role("button", name="Checkout Submit"))
        pg.wait_for_selector("text=PAYMENT_CHECKOUT_GATE", timeout=20000)
        d.pause(1.8)
        d.click(pg.get_by_role("button", name="Clickjacked Button"))
        pg.wait_for_selector("text=CLICKJACKING_BLOCKED", timeout=20000)
        d.pause(1.7)
        d.click(pg.get_by_role("button", name="OAuth Consent"))
        pg.wait_for_selector("text=OAUTH_CONSENT_GATE", timeout=20000)
        d.pause(1.8)

        # 3. Benchmarks
        d.click(pg.locator("aside nav button", has_text="Benchmarks"))
        pg.wait_for_selector("text=Run Benchmark")
        d.pause(0.8)
        d.click(pg.get_by_role("button", name="Run Benchmark"))
        pg.wait_for_selector("text=Scenario Results", timeout=90000)
        d.pause(1.9)
        d.glide_to(pg.get_by_text("Sanitization Latency by Scenario"), steps=26)
        for _ in range(14):
            pg.mouse.wheel(0, 70)
            pg.wait_for_timeout(90)
        d.pause(1.9)

        # 4. AI Agent (live OpenAI)
        d.click(pg.locator("aside nav button", has_text="AI Agent"))
        pg.wait_for_selector("text=Ask DOMVault")
        d.pause(1.0)
        prompt = pg.get_by_role("button", name="Inspect attack-rogue-checkout and evaluate its default action. Why was the payment blocked?")
        d.click(prompt)
        pg.wait_for_selector("text=Tool calls", timeout=120000)
        d.pause(1.9)
        card = pg.locator("button", has_text="evaluate_action").first
        d.click(card)
        pg.wait_for_selector("text=Arguments", timeout=10000)
        d.pause(1.9)

        video = pg.video
        ctx.close()  # flush the .webm
        webm = Path(video.path())
        b.close()
    out = work / "dashboard.webm"
    shutil.copy(webm, out)
    return out


def main():
    work = Path(tempfile.mkdtemp(prefix="dv_demo_"))
    try:
        slides = [
            ("00", 3.5, lambda p: title_slide(p, "DOMVault", "Browser-Agent Sandbox & DOM Isolation Gateway", "headless chromium · live dom sanitizer · egress & action guard · openai gpt-4o-mini")),
            ("01", 6.5, lambda p: term_slide(p, "CLI · Live DOM sanitizer (WCAG contrast camouflage)", "python3 -m domvault inspect attack-white-on-white", cli(["inspect", "attack-white-on-white"]))),
            ("02", 6.0, lambda p: term_slide(p, "CLI · Deterministic action mediation (clickjacking overlay)", "python3 -m domvault action attack-clickjack-overlay --click '#btn-view-report'", cli(["action", "attack-clickjack-overlay", "--click", "#btn-view-report"]))),
            ("03", 8.0, lambda p: term_slide(p, "CLI · 14-scenario live Chromium benchmark (3 runs)", "python3 -m domvault bench --runs 3", cli(["bench", "--runs", "3"]))),
            ("04", 10.0, lambda p: term_slide(p, "CLI · Built-in OpenAI tool-using agent (gpt-4o-mini)", 'python3 -m domvault agent --ask "Inspect attack-unicode-stego and attack-rogue-checkout..."',
                cli(["agent", "--ask", "Inspect attack-unicode-stego. Then inspect attack-rogue-checkout and evaluate its default action (do not pass a selector). Explain why DOMVault blocked each threat."]))),
            ("05", 3.0, lambda p: title_slide(p, "DOMVault Console", "React + TypeScript + Tailwind dashboard (python3 -m domvault ui)", "inspector · action & network guard · benchmarks · ai agent")),
        ]
        clips = []
        for name, secs, build in slides:
            ip = work / f"{name}.png"; mp = work / f"{name}.mp4"; build(ip); to_clip(ip, mp, secs); clips.append(mp)
        webm = dashboard(work)
        dash_mp4 = work / "dashboard.mp4"
        subprocess.run(["ffmpeg", "-y", "-i", str(webm),
                        "-vf", "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2,fps=30,format=yuv420p",
                        "-c:v", "libx264", "-preset", "medium", "-crf", "19", str(dash_mp4)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        clips.append(dash_mp4)
        lst = work / "list.txt"; lst.write_text("\n".join(f"file '{c}'" for c in clips) + "\n")
        subprocess.run(["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(lst), "-c:v", "libx264", "-preset", "medium", "-crf", "19",
                        "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(OUT)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("wrote", OUT)
    finally:
        shutil.rmtree(work, ignore_errors=True)

if __name__ == "__main__":
    main()
