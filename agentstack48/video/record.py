#!/usr/bin/env python3
"""Record the Agent Stack 48 demo video from the LIVE demo site.

Every agent run in the video is a real run against https://redactgate-mcp.mmix.biz
(real Gemini calls). Frames come from a CDP screencast (crisp, timestamped); narration is
edge-tts; subtitles are burned in and also written as SRT.

    python3 agentstack48/video/record.py            # -> agentstack48/video/out/redactgate-mcp-demo.mp4
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import subprocess
import time
from pathlib import Path

from playwright.async_api import async_playwright

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
FRAMES = OUT / "frames"
URL = os.environ.get("DEMO_URL", "https://redactgate-mcp.mmix.biz/")
EDGE_TTS = os.environ.get("EDGE_TTS", "/data/venvs/edge-tts/bin/edge-tts")
VOICE = os.environ.get("VOICE", "en-US-AndrewNeural")
W, H, DSF = 1280, 720, 1.5  # -> 1920x1080 device pixels, larger text

NARRATION = json.loads((HERE / "narration.json").read_text())


def tts(key: str, text: str) -> tuple[Path, float]:
    p = OUT / f"say-{key}.mp3"
    stamp = OUT / f"say-{key}.txt"
    if not p.exists() or not stamp.exists() or stamp.read_text() != text:
        for attempt in range(6):
            r = subprocess.run([EDGE_TTS, "--voice", VOICE, "--rate=+4%", "--text", text, "--write-media", str(p)],
                               capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(3 + 3 * attempt)
        else:
            raise SystemExit(f"edge-tts failed for {key}: {r.stderr[-300:]!r}")
        stamp.write_text(text)
    d = float(subprocess.check_output(["ffprobe", "-v", "error", "-show_entries", "format=duration",
                                       "-of", "csv=p=0", str(p)], text=True))
    return p, d


SMOOTH = """([y, ms]) => new Promise(res => {
  const y0 = scrollY, t0 = performance.now(), dy = y - y0;
  const ease = t => t < .5 ? 4*t*t*t : 1 - Math.pow(-2*t + 2, 3) / 2;
  function step(now) { const k = Math.min(1, (now - t0) / ms); scrollTo(0, y0 + dy * ease(k));
    k < 1 ? requestAnimationFrame(step) : res(); }
  requestAnimationFrame(step); })"""

SCROLL_EL = """([sel, ms]) => new Promise(res => {
  const el = document.querySelector(sel); const y0 = el.scrollTop, t0 = performance.now(), dy = el.scrollHeight - el.clientHeight - y0;
  function step(now) { const k = Math.min(1, (now - t0) / ms); el.scrollTop = y0 + dy * k; k < 1 ? requestAnimationFrame(step) : res(); }
  requestAnimationFrame(step); })"""


async def scroll_to(page, selector: str, offset: int = 80, ms: int = 1400) -> None:
    y = await page.evaluate(f"document.querySelector('{selector}').getBoundingClientRect().top + scrollY - {offset}")
    await page.evaluate(SMOOTH, [y, ms])


async def wait_done(page, timeout: int = 120000) -> None:
    await page.wait_for_function("document.querySelector('#state').textContent.startsWith('done')", timeout=timeout)


# ── scenes ────────────────────────────────────────────────────────────────

async def s_hero(page, d):
    await page.goto(URL, wait_until="domcontentloaded")
    await page.wait_for_timeout(max(1000, d * 1000 - 1800))
    await scroll_to(page, "#run", 20, 1600)


async def s_baseline(page, d):
    await page.click("text=01 · new client intake")
    await page.wait_for_timeout(2500)
    await page.click("#gobase")
    await wait_done(page)
    await page.wait_for_timeout(600)
    await scroll_to(page, "#m1", 140, 1400)
    await page.wait_for_timeout(1200)
    await page.evaluate(SCROLL_EL, ["#wire", 5000])


async def s_airlock(page, d):
    await scroll_to(page, "#run", 20, 1200)
    await page.wait_for_timeout(500)
    await page.click("#go")
    await wait_done(page)
    await page.wait_for_timeout(1500)
    await scroll_to(page, "#m1", 140, 1400)
    await page.wait_for_timeout(1500)
    await page.evaluate(SCROLL_EL, ["#wire", 4000])
    await page.wait_for_timeout(800)
    await scroll_to(page, "#reply", 120, 1600)
    await page.wait_for_timeout(5500)
    await scroll_to(page, "#audit", 520, 1400)


async def s_guard(page, d):
    await scroll_to(page, "#try", 20, 1600)
    await page.fill("#pin", "Please refund Jordan Ellis, SIN 130 692 544, at jordan.ellis@example.com.")
    await page.select_option("#dest", "external")
    await page.wait_for_timeout(1200)
    await page.click("[data-t=check_outbound]")
    await page.wait_for_timeout(6800)
    await page.fill("#pin", "Please call Jordan Ellis at jordan.ellis@example.com about the refund.")
    await page.select_option("#dest", "wellknown:pii-redact")
    await page.wait_for_timeout(1200)
    await page.click("[data-t=check_outbound]")
    await page.wait_for_timeout(9000)
    await page.select_option("#dest", "wellknown:redactgate-mcp")
    await page.click("[data-t=vet_destination]")


async def s_numbers(page, d):
    await scroll_to(page, "#numbers", 20, 1600)


async def s_claude(page, d):
    await page.goto(URL.rstrip("/") + "/claude-run", wait_until="domcontentloaded")
    await page.wait_for_timeout(7000)
    await page.evaluate(SMOOTH, [700, 6000])


async def s_connect(page, d):
    await page.goto(URL, wait_until="domcontentloaded")
    await page.wait_for_timeout(600)
    await scroll_to(page, "#connect", 20, 1600)
    await page.wait_for_timeout(max(1500, d * 1000 - 5500))
    await page.evaluate("""() => { const o = document.createElement('div');
      o.style.cssText = 'position:fixed;inset:0;z-index:99;display:flex;flex-direction:column;justify-content:center;padding:0 8vw;background:rgba(15,20,23,.94);opacity:0;transition:opacity .8s';
      o.innerHTML = `<div style="font:600 64px/1.05 Geist,sans-serif;letter-spacing:-.03em;color:#D9E1E4;max-width:15ch">RedactGate MCP</div>
        <div style="font:400 26px/1.5 Geist,sans-serif;color:#8B9AA1;margin-top:18px">A privacy airlock for AI agents</div>
        <div style="font:500 22px/1.9 'Geist Mono',monospace;color:#4FB3BC;margin-top:34px">redactgate-mcp.mmix.biz<br>github.com/ctmakc/redactgate<br>wellknown.network/agents/redactgate-mcp</div>`;
      document.body.appendChild(o); requestAnimationFrame(() => o.style.opacity = 1); }""")


SCENES = [("hero", s_hero), ("baseline", s_baseline), ("airlock", s_airlock), ("guard", s_guard),
          ("numbers", s_numbers), ("claude", s_claude), ("connect", s_connect)]


async def record() -> list[dict]:
    OUT.mkdir(parents=True, exist_ok=True)
    for f in FRAMES.glob("*.jpg"):
        f.unlink()
    FRAMES.mkdir(exist_ok=True)
    audio = {k: tts(k, NARRATION[k]) for k, _ in SCENES}
    events: list[dict] = []
    frames: list[tuple[float, str]] = []
    async with async_playwright() as p:
        b = await p.chromium.launch(args=["--hide-scrollbars"])
        ctx = await b.new_context(viewport={"width": W, "height": H}, device_scale_factor=DSF,
                                  color_scheme="dark", locale="en-CA")
        page = await ctx.new_page()
        await page.goto("data:text/html,<body style='background:%230F1417'></body>")
        cdp = await ctx.new_cdp_session(page)
        n = 0

        def on_frame(ev):
            nonlocal n
            n += 1
            name = FRAMES / f"{n:06d}.jpg"
            name.write_bytes(base64.b64decode(ev["data"]))
            frames.append((ev["metadata"]["timestamp"], name.name))
            asyncio.ensure_future(cdp.send("Page.screencastFrameAck", {"sessionId": ev["sessionId"]}))

        cdp.on("Page.screencastFrame", on_frame)
        await cdp.send("Page.startScreencast", {"format": "jpeg", "quality": 92,
                                                "maxWidth": int(W * DSF), "maxHeight": int(H * DSF)})
        await page.wait_for_timeout(500)
        for key, fn in SCENES:
            mp3, dur = audio[key]
            t = time.time()
            events.append({"key": key, "t": t, "dur": dur, "audio": str(mp3), "text": NARRATION[key]})
            act = asyncio.ensure_future(fn(page, dur))
            await asyncio.gather(act, page.wait_for_timeout(dur * 1000 + 700))
            events[-1]["end"] = time.time()
        await page.wait_for_timeout(2500)
        await cdp.send("Page.stopScreencast")
        await b.close()
    (OUT / "events.json").write_text(json.dumps({"events": events, "frames": frames}, indent=1))
    return events


def chunks(text: str, limit: int = 72) -> list[str]:
    out = []
    for sent in re.split(r"(?<=[.!?:])\s+", text.strip()):
        cur = ""
        for w in sent.split():
            if cur and len(cur) + 1 + len(w) > limit:
                out.append(cur)
                cur = w
            else:
                cur = f"{cur} {w}".strip()
        if cur:
            out.append(cur)
    return out


def ts(t: float, sep: str) -> str:
    ms = int(round(t * 1000))
    if sep == ".":
        cs = ms // 10
        return f"{cs // 360000}:{cs // 6000 % 60:02d}:{cs // 100 % 60:02d}.{cs % 100:02d}"
    return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"


def build() -> Path:
    data = json.loads((OUT / "events.json").read_text())
    events, frames = data["events"], data["frames"]
    t0 = events[0]["t"]
    frames = [(t, f) for t, f in frames if t >= t0 - 0.05]
    end = events[-1]["end"] + 2.0
    lines = []
    for i, (t, f) in enumerate(frames):
        nxt = frames[i + 1][0] if i + 1 < len(frames) else end
        lines.append(f"file '{FRAMES / f}'\nduration {max(0.001, nxt - t):.4f}")
    lines.append(f"file '{FRAMES / frames[-1][1]}'")
    (OUT / "frames.txt").write_text("\n".join(lines))
    total = end - t0
    ass = ["[Script Info]", "ScriptType: v4.00+", "PlayResX: 1920", "PlayResY: 1080", "WrapStyle: 0", "",
           "[V4+ Styles]",
           "Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, MarginR, MarginV, Encoding",
           "Style: Sub,DejaVu Sans,34,&H00E4E1D9,&H00E4E1D9,&H00171410,&H00171410,0,0,0,0,100,100,0,0,3,14,0,2,180,180,36,1",
           "", "[Events]", "Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text"]
    srt, k = [], 0
    for e in events:
        parts = chunks(e["text"])
        weights = [max(12, len(p)) for p in parts]
        t = e["t"] - t0
        for ptxt, wgt in zip(parts, weights, strict=True):
            d = e["dur"] * wgt / sum(weights)
            ass.append(f"Dialogue: 0,{ts(t, '.')},{ts(t + d, '.')},Sub,,0,0,0,,{ptxt}")
            k += 1
            srt.append(f"{k}\n{ts(t, ',')} --> {ts(t + d, ',')}\n{ptxt}\n")
            t += d
    (OUT / "subs.ass").write_text("\n".join(ass) + "\n")
    final = OUT / "redactgate-mcp-demo.mp4"
    final.with_suffix(".srt").write_text("\n".join(srt))
    inputs, filt, labels = ["-f", "concat", "-safe", "0", "-i", str(OUT / "frames.txt")], [], []
    for i, e in enumerate(events, 1):
        inputs += ["-i", e["audio"]]
        ms = int(round((e["t"] - t0) * 1000))
        filt.append(f"[{i}:a]aresample=48000,adelay={ms}|{ms},apad[a{i}]")
        labels.append(f"[a{i}]")
    filt.append(f"[0:v]fps=30,scale=1920:1080:flags=lanczos,format=yuv420p,ass={OUT / 'subs.ass'}[v]")
    filt.append(f"{''.join(labels)}amix=inputs={len(labels)}:normalize=0:duration=longest,atrim=0:{total:.3f},loudnorm=I=-16:TP=-1.5:LRA=11[a]")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", *inputs, "-filter_complex", ";".join(filt),
                    "-map", "[v]", "-map", "[a]", "-c:v", "libx264", "-preset", "medium", "-crf", "20",
                    "-c:a", "aac", "-b:a", "160k", "-t", f"{total:.3f}", "-movflags", "+faststart", str(final)],
                   check=True)
    print(final, f"{total:.1f}s", "scenes:", [(e["key"], round(e["t"] - t0, 1)) for e in events])
    return final


if __name__ == "__main__":
    import sys

    if "--build-only" not in sys.argv:
        asyncio.run(record())
    build()
