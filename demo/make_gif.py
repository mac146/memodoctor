"""Draw an animated GIF of a real memdoctor run (no screen recorder needed).

Types the demo commands, then reveals the real scan report line by line.
Needs Pillow and a monospace font (Consolas on Windows, DejaVu Sans Mono on Linux).

    python demo/seed.py redis://localhost:6390/0 --yes-flush
    python demo/make_gif.py redis://localhost:6390/0 docs/demo.gif
"""
from __future__ import annotations

import io
import os
import sys

from PIL import Image, ImageDraw, ImageFont
from rich.console import Console

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from memdoctor.cli import render  # noqa: E402
from memdoctor.scan import scan  # noqa: E402

COLS, FONT_SIZE, PAD = 104, 15, 14
BG, FG = (24, 26, 33), (220, 223, 228)
FONTS = ["C:/Windows/Fonts/consola.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
         "/System/Library/Fonts/Menlo.ttc"]
BOLD = ["C:/Windows/Fonts/consolab.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"]
ANSI = {"black": (40, 42, 54), "red": (255, 110, 103), "green": (95, 215, 120), "yellow": (240, 200, 90),
        "blue": (100, 160, 255), "magenta": (220, 130, 230), "cyan": (90, 210, 220), "white": FG}


def _font(paths):
    for p in paths:
        if os.path.exists(p):
            return ImageFont.truetype(p, FONT_SIZE)
    return ImageFont.load_default()


def _color(c, default):
    if c is None:
        return default
    if c.triplet is not None:
        return tuple(c.triplet)
    return ANSI.get(c.name.replace("bright_", ""), default)


def report_lines(url: str):
    """The real report as lines of (text, rgb, bold, dim) segments."""
    console = Console(width=COLS, force_terminal=True, color_system="truecolor", record=True,
                      file=io.StringIO())
    render(scan(url), console)
    lines, cur = [], []
    for seg in console._record_buffer:   # rich keeps every printed segment here
        for i, part in enumerate(seg.text.split("\n")):
            if i:
                lines.append(cur)
                cur = []
            if part:
                st = seg.style
                fg = _color(st.color, FG) if st else FG
                if st and st.dim:
                    fg = tuple(int(v * 0.6) for v in fg)
                cur.append((part, fg, bool(st and st.bold)))
    if cur:
        lines.append(cur)
    return lines


def main(url: str, out: str):
    font, bold = _font(FONTS), _font(BOLD)
    cw = font.getbbox("M")[2]
    lh = FONT_SIZE + 4
    report = report_lines(url)
    cmds = [("python demo/seed.py redis://localhost:6390/0 --yes-flush",
             [[("seeded 3,489 keys (4 planted memories hidden among them)", FG, False)]]),
            ("memdoctor scan redis://localhost:6390/0", report)]
    rows = 2 + sum(1 + len(o) for _, o in cmds)
    W, H = PAD * 2 + cw * COLS, PAD * 2 + lh * rows

    frames, durations, screen = [], [], []

    def snap(ms):
        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)
        for y, line in enumerate(screen):
            x = PAD
            for text, rgb, b in line:
                d.text((x, PAD + y * lh), text, font=bold if b else font, fill=rgb)
                x += cw * len(text)
        frames.append(img)
        durations.append(ms)

    prompt = ("$ ", (95, 215, 120), True)
    for cmd, output in cmds:
        screen.append([prompt])
        step = max(1, len(cmd) // 14)
        for i in range(step, len(cmd) + step, step):
            screen[-1] = [prompt, (cmd[:i], FG, False)]
            snap(60)
        snap(400)
        chunk = 4 if len(output) > 10 else len(output)
        for i in range(0, len(output), chunk):
            screen.extend(output[i:i + chunk])
            snap(140)
        snap(900)
    snap(5000)
    frames[0].save(out, save_all=True, append_images=frames[1:], duration=durations,
                   loop=0, optimize=True)
    print(f"saved {out}: {len(frames)} frames, {W}x{H}, {os.path.getsize(out) // 1024} KB")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
