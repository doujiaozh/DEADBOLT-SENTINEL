"""Generate the 4:3 poster (1200x900) for the Toy listing.

Everything is drawn procedurally with PIL - no stock art, no external assets -
to match the trailer's visual language: void background, hex lattice, a real
polar radar sweep with a decaying phosphor arm, tracked monospace type, film
grain, scanlines and a hint of chromatic fringing.
"""

import math
import os
import random

import numpy as np
from PIL import Image, ImageDraw, ImageFont

W, H = 1200, 900
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "cover_1200x900.png")

VOID = (5, 7, 10)
BONE = (232, 241, 245)
STEEL = (90, 107, 117)
DIM = (46, 59, 68)
CYAN = (0, 240, 255)
ALERT = (255, 45, 85)
AMBER = (255, 179, 0)
LIME = (57, 255, 136)


def load_font(candidates, size):
    for path in candidates:
        if os.path.isfile(path):
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
    return ImageFont.load_default()


MONO_BOLD = ["C:/Windows/Fonts/consolab.ttf", "C:/Windows/Fonts/consola.ttf"]
MONO = ["C:/Windows/Fonts/consola.ttf"]
CJK_BOLD = ["C:/Windows/Fonts/simhei.ttf", "C:/Windows/Fonts/msyhbd.ttf", "C:/Windows/Fonts/msyh.ttc"]
CJK = ["C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/simhei.ttf"]


def tracked(draw, xy, text, font, fill, tracking=0.0):
    x, y = xy
    for ch in text:
        draw.text((x, y), ch, font=font, fill=fill)
        x += font.getlength(ch) + tracking


def tracked_width(text, font, tracking=0.0):
    if not text:
        return 0.0
    return sum(font.getlength(c) for c in text) + tracking * (len(text) - 1)


def tracked_center(draw, cx, y, text, font, fill, tracking=0.0):
    w = tracked_width(text, font, tracking)
    tracked(draw, (cx - w / 2.0, y), text, font, fill, tracking)


def hex_outline(draw, cx, cy, radius, color, width=1):
    points = []
    for i in range(6):
        a = math.pi / 3 * i + math.pi / 6
        points.append((cx + radius * math.cos(a), cy + radius * math.sin(a)))
    draw.line(points + [points[0]], fill=color, width=width)


def build():
    rng = random.Random(20261213)
    img = Image.new("RGB", (W, H), VOID)
    draw = ImageDraw.Draw(img, "RGBA")

    # --- background wash ---------------------------------------------------
    for y in range(H):
        t = y / float(H)
        r = int(5 + 3 * t)
        g = int(7 + 5 * t)
        b = int(10 + 8 * t)
        draw.line([(0, y), (W, y)], fill=(r, g, b))

    # --- hex lattice -------------------------------------------------------
    for row in range(-1, int(H / 38) + 2):
        for col in range(-1, int(W / 34) + 2):
            cx = col * 34 + (17 if row % 2 else 0)
            cy = row * 38
            hex_outline(draw, cx, cy, 26, (30, 40, 48, 150), 1)

    # --- radar -------------------------------------------------------------
    cx, cy, R = 690, 430, 300
    draw.ellipse([cx - R, cy - R, cx + R, cy + R], outline=(70, 84, 92, 220), width=2)
    for k in (0.25, 0.5, 0.75):
        draw.ellipse([cx - R * k, cy - R * k, cx + R * k, cy + R * k],
                     outline=(46, 59, 68, 190), width=1)
    for i in range(12):
        a = i * math.pi / 6
        draw.line([(cx, cy), (cx + math.cos(a) * R, cy + math.sin(a) * R)],
                  fill=(46, 59, 68, 150), width=1)

    sweep_a = math.radians(-58)
    trail = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    tdraw = ImageDraw.Draw(trail, "RGBA")
    steps = 26
    for i in range(steps):
        a = sweep_a - i * 0.016
        alpha = int(120 * (1 - i / float(steps)) ** 1.7)
        tdraw.line([(cx, cy), (cx + math.cos(a) * R, cy + math.sin(a) * R)],
                   fill=(0, 240, 255, alpha), width=3)
    img = Image.alpha_composite(img.convert("RGBA"), trail).convert("RGB")
    draw = ImageDraw.Draw(img, "RGBA")
    draw.line([(cx, cy), (cx + math.cos(sweep_a) * R, cy + math.sin(sweep_a) * R)],
              fill=(190, 250, 255, 235), width=3)

    blips = [
        (math.radians(-20), 0.62, ALERT, 7),
        (math.radians(24), 0.86, AMBER, 6),
        (math.radians(96), 0.48, CYAN, 5),
        (math.radians(150), 0.74, ALERT, 6),
        (math.radians(196), 0.34, LIME, 4),
        (math.radians(258), 0.9, AMBER, 6),
        (math.radians(310), 0.55, CYAN, 5),
    ]
    for angle, reach, colour, size in blips:
        bx = cx + math.cos(angle) * R * reach
        by = cy + math.sin(angle) * R * reach
        for ring, alpha in ((size * 4.2, 26), (size * 2.4, 46)):
            draw.ellipse([bx - ring, by - ring, bx + ring, by + ring],
                         fill=(colour[0], colour[1], colour[2], alpha))
        draw.ellipse([bx - size, by - size, bx + size, by + size], fill=colour)

    # core at the centre of the scope
    hex_outline(draw, cx, cy, 30, CYAN, 2)
    draw.ellipse([cx - 12, cy - 12, cx + 12, cy + 12], fill=(0, 240, 255, 90))
    draw.ellipse([cx - 6, cy - 6, cx + 6, cy + 6], fill=(0, 240, 255, 235))

    # decoy ports ring
    for i, port in enumerate([23, 2323, 3306, 5900, 6379, 9200, 11211, 23231, 31337]):
        a = i * (2 * math.pi / 9) - math.pi / 2
        px = cx + math.cos(a) * R * 0.82
        py = cy + math.sin(a) * R * 0.82
        hex_outline(draw, px, py, 9, (255, 179, 0, 190), 1)
        f = load_font(MONO, 11)
        tracked_center(draw, px, py - 26, str(port), f, (255, 179, 0, 200), 0.5)

    # --- type block --------------------------------------------------------
    title_font = load_font(MONO_BOLD, 92)
    tracked(draw, (76, 78), "DEADBOLT", title_font, BONE, 7.0)

    cjk_font = load_font(CJK_BOLD, 40)
    tracked(draw, (80, 188), "赛博哨兵", cjk_font, CYAN, 14.0)

    sub_font = load_font(MONO, 17)
    tracked(draw, (82, 246), "C Y B E R   S E N T I N E L", sub_font, STEEL, 3.0)

    draw.line([(82, 286), (596, 286)], fill=(0, 240, 255, 130), width=2)
    draw.line([(82, 292), (420, 292)], fill=(255, 45, 85, 150), width=2)

    body = load_font(MONO, 19)
    lines = [
        (BONE, "HONEYPOT DECOY  ·  PROBABILITY SCORE  ·  STATE MACHINE"),
        (STEEL, "诱捕 -> 取证 -> 定罪，弱信号永远不能定罪"),
        (STEEL, "single file  ·  no dependencies  ·  runs anywhere"),
    ]
    y = 322
    for colour, text in lines:
        tracked(draw, (82, y), text, body, colour, 1.2)
        y += 34

    # doctrine plate
    plate_y = 470
    draw.rectangle([82, plate_y, 600, plate_y + 118], outline=(46, 59, 68, 230), width=1)
    mono_s = load_font(MONO_BOLD, 16)
    tracked(draw, (100, plate_y + 14), "WEAK SIGNAL CAP", mono_s, AMBER, 2.0)
    tracked(draw, (100, plate_y + 38), "flag 35   ·   convict 70", load_font(MONO, 15), STEEL, 1.0)
    draw.rectangle([100, plate_y + 70, 580, plate_y + 82], outline=(70, 84, 92, 220), width=1)
    draw.rectangle([100, plate_y + 70, 100 + int(480 * 0.40), plate_y + 82], fill=(255, 179, 0, 150))
    draw.rectangle([100, plate_y + 70, 100 + int(480 * 0.70), plate_y + 82], fill=(255, 45, 85, 90))
    draw.line([(100 + int(480 * 0.35), plate_y + 66), (100 + int(480 * 0.35), plate_y + 86)],
              fill=(255, 179, 0, 255), width=2)
    draw.line([(100 + int(480 * 0.70), plate_y + 66), (100 + int(480 * 0.70), plate_y + 86)],
              fill=(255, 45, 85, 255), width=2)
    tracked(draw, (100, plate_y + 92), "40.0 capped  ->  never convicts alone", load_font(MONO, 14), (150, 90, 100), 0.8)

    # --- HUD chrome --------------------------------------------------------
    hud = load_font(MONO, 13)
    tracked(draw, (76, 40), "DEADBOLT//SENTINEL", hud, (70, 84, 92, 255), 3.0)
    right = "v1.0.0  ·  MIT"
    tracked(draw, (W - 76 - tracked_width(right, hud, 2.5), 40), right, hud, (70, 84, 92, 255), 2.5)

    # corner brackets
    for (bx, by, dx, dy) in ((40, 40, 1, 1), (W - 40, 40, -1, 1), (40, H - 40, 1, -1), (W - 40, H - 40, -1, -1)):
        draw.line([(bx, by), (bx + dx * 34, by)], fill=(46, 59, 68, 255), width=2)
        draw.line([(bx, by), (bx, by + dy * 34)], fill=(46, 59, 68, 255), width=2)

    footer = "github.com/doujiaozh/DEADBOLT-SENTINEL"
    tracked(draw, (76, H - 74), footer, load_font(MONO, 15), (60, 74, 82), 1.0)

    status = "DECOY MESH ONLINE   ·   9 LISTENERS   ·   0 PACKETS CAPTURED"
    tracked(draw, (W - 76 - tracked_width(status, load_font(MONO, 13), 1.5), H - 72),
            status, load_font(MONO, 13), (0, 240, 255, 170), 1.5)

    # --- finishing: aberration, scanlines, grain, vignette -----------------
    arr = np.asarray(img, dtype=np.float32)
    out = arr.copy()
    shift = 2
    out[:, :, 0] = np.roll(arr[:, :, 0], -shift, axis=1)
    out[:, :, 2] = np.roll(arr[:, :, 2], shift, axis=1)
    arr = out

    arr[::3, :, :] *= 0.86

    noise = np.random.default_rng(7).normal(0.0, 1.9, (H, W, 1)).astype(np.float32)
    arr += noise

    ys = np.linspace(-1.0, 1.0, H, dtype=np.float32)[:, None]
    xs = np.linspace(-1.0, 1.0, W, dtype=np.float32)[None, :]
    radius = np.sqrt(xs ** 2 + ys ** 2) / math.sqrt(2.0)
    vignette = np.clip(1.0 - 0.55 * radius ** 2.2, 0.0, 1.0)[..., None]
    arr *= vignette

    arr = np.clip(arr, 0, 255).astype(np.uint8)
    Image.fromarray(arr, "RGB").save(OUT, "PNG", optimize=True)

    info = Image.open(OUT)
    print("wrote %s  %dx%d  %.1f KB" % (OUT, info.size[0], info.size[1],
                                        os.path.getsize(OUT) / 1024.0))


if __name__ == "__main__":
    build()
