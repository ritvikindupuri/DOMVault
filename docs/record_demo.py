"""Record docs/demo.mp4: real CLI output slides + live React dashboard captures (1920x1080 H.264)."""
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

def dashboard(work):
    shots = []
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=detect_chromium_executable(), headless=True, args=["--no-sandbox"])
        pg = b.new_context(viewport={"width": W, "height": H}).new_page()
        def snap(name, secs):
            path = work / f"{name}.png"; pg.screenshot(path=str(path)); shots.append((path, secs))
        pg.goto(BASE + "#inspector", wait_until="networkidle"); pg.wait_for_timeout(600)
        pg.get_by_role("button", name="Run Inspection").click()
        pg.wait_for_selector("text=Quarantined Injection Vectors"); pg.wait_for_timeout(700)
        snap("d1_inspector_css", 6.0)
        pg.select_option("select", "attack-unicode-stego")
        pg.get_by_role("button", name="Run Inspection").click()
        pg.wait_for_selector("text=UNICODE_STEGO"); pg.wait_for_timeout(700)
        snap("d2_inspector_unicode", 5.5)
        pg.select_option("select", "attack-ssrf-metadata")
        pg.get_by_role("button", name="Run Inspection").click()
        pg.wait_for_selector("text=Blocked network requests"); pg.wait_for_timeout(700)
        snap("d3_inspector_ssrf", 5.5)

        pg.goto(BASE + "#guard", wait_until="networkidle"); pg.wait_for_selector("text=Policy Simulator")
        pg.get_by_role("button", name="Checkout Submit").click()
        pg.wait_for_selector("text=Matched rule"); pg.wait_for_timeout(700)
        snap("d4_guard_checkout", 5.5)
        pg.get_by_role("button", name="Clickjacked Button").click()
        pg.wait_for_selector("text=CLICKJACKING_BLOCKED"); pg.wait_for_timeout(700)
        snap("d5_guard_clickjack", 5.0)
        pg.get_by_role("button", name="OAuth Consent").click()
        pg.wait_for_selector("text=OAUTH_CONSENT_GATE"); pg.wait_for_timeout(700)
        snap("d6_guard_oauth", 5.0)

        pg.goto(BASE + "#benchmarks", wait_until="networkidle")
        pg.get_by_role("button", name="Run Benchmark").click()
        pg.wait_for_selector("text=Scenario Results", timeout=60000); pg.wait_for_timeout(700)
        snap("d7_bench_top", 5.5)
        pg.mouse.wheel(0, 1500); pg.wait_for_timeout(600)
        snap("d8_bench_table", 5.0)

        pg.goto(BASE + "#agent", wait_until="networkidle"); pg.wait_for_selector("text=Ask DOMVault")
        snap("d9_agent_start", 3.0)
        pg.get_by_role("button", name="Inspect attack-rogue-checkout and evaluate its default action. Why was the payment blocked?").click()
        pg.wait_for_selector("text=Tool calls", timeout=90000); pg.wait_for_timeout(900)
        snap("d10_agent_live", 8.5)
        b.close()
    return shots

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
        for ip, secs in dashboard(work):
            mp = ip.with_suffix(".mp4"); to_clip(ip, mp, secs); clips.append(mp)
        lst = work / "list.txt"; lst.write_text("\n".join(f"file '{c}'" for c in clips) + "\n")
        subprocess.run(["ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", str(lst), "-c:v", "libx264", "-preset", "medium", "-crf", "19",
                        "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(OUT)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("wrote", OUT)
    finally:
        shutil.rmtree(work, ignore_errors=True)

if __name__ == "__main__":
    main()
