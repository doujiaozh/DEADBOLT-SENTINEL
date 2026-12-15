"""Generate the 1:1 Toy icon (500x500).

Separate artefact from the 4:3 cover: an icon is read at 64-128 px in a list, so
it has to be a mark, not a poster crop -- fewer elements, heavier type, and a
layout that survives a circular crop.

Drawn at 2x and downscaled so circles and type stay antialiased. No film grain:
high-frequency noise is incompressible and would triple the PNG size for no
gain an icon can show.
"""

import math
import os
import random

import numpy as np
from PIL import Image, ImageDraw, ImageFont

OUT_SIZE = 500
S = 2                      # supersampling factor
W = H = OUT_SIZE * S
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "icon_500x500.png")

VOID = (5, 7, 10)
BONE = (232, 241, 245)
STEEL = (90, 107, 117)
DIM = (46, 59, 68)
CYAN = (0, 240, 255)
ALERT = (255, 45, 85)
AMBER = (255, 179, 0)
LIME = (39, 255, 136)

MONO_BOLD = ["C:/Windows/Fonts/consolab.ttf", "C:/Windows/Fonts/consola.ttf"]
MONO = ["C:/Windows/Fonts/consola.ttf"]
CJK_BOLD = ["C:/Windows/Fonts/simhei.ttf", "C:/Windows/Fonts/msyhbd.ttf", "C:/Windows/Fonts/msyh.ttc"]


def load_font(candidates, size):
    for path in candidates:
        if os.path.isfile(path):
            try:
                return ImageFont.truetype(path, size)
            except Exception:
                continue
    return ImageFont.load_default()


def tracked_width(text, font, tracking=0.0):
    if not text:
        return 0.0
    return sum(font.getlength(c) for c in text) + tracking * (len(text) - 1)


def tracked(draw, xy, text, font, fill, tracking=0.0):
    x, y = xy
    for ch in text:
        draw.text((x, y), ch, font=font, fill=fill)
        x += font.getlength(ch) + tracking


def tracked_center(draw, cx, y, text, font, fill, tracking=0.0):
    width = tracked_width(text, font, tracking)
    tracked(draw, (cx - width / 2.0, y), text, font, fill, tracking)
    return width


def hex_points(cx, cy, radius, rot=0.0):
    pts = []
    for i in range(6):
        a = math.pi / 3 * i + rot
        pts.append((cx + radius * math.cos(a), cy + radius * math.sin(a)))
    return pts


def build():
    rng = random.Random(20261214)
    img = Image.new("RGB", (W, H), VOID)
    draw = ImageDraw.Draw(img, "RGBA")

    # --- vertical wash -----------------------------------------------------
    for y in range(H):
        t = y / float(H)
        draw.line([(0, y), (W, y)],
                  fill=(int(5 + 4 * t), int(7 + 6 * t), int(10 + 10 * t)))

    # --- hex lattice (faint) ----------------------------------------------
    for row in range(-1, int(H / 46) + 2):
        for col in range(-1, int(W / 41) + 2):
            cx = col * 41 + (20 if row % 2 else 0)
            cy = row * 46
            pts = hex_points(cx, cy, 32)
            draw.line(pts + [pts[0]], fill=(28, 38, 46, 120), width=1)

    # --- radar -------------------------------------------------------------
    cx, cy, R = 500, 412, 316
    draw.ellipse([cx - R * 1.06, cy - R * 1.06, cx + R * 1.06, cy + R * 1.06],
                 outline=(0, 240, 255, 34), width=10)
    draw.ellipse([cx - R, cy - R, cx + R, cy + R], outline=(96, 118, 130, 245), width=4)
    for k in (0.32, 0.58, 0.82):
        draw.ellipse([cx - R * k, cy - R * k, cx + R * k, cy + R * k],
                     outline=(56, 70, 80, 210), width=2)
    for i in range(12):
        a = i * math.pi / 6
        draw.line([(cx, cy), (cx + math.cos(a) * R, cy + math.sin(a) * R)],
                  fill=(46, 59, 68, 155), width=2)

    # sweep with phosphor trail on its own layer
    sweep_a = math.radians(-62)
    trail = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    tdraw = ImageDraw.Draw(trail, "RGBA")
    steps = 30
    for i in range(steps):
        a = sweep_a - i * 0.0155
        alpha = int(150 * (1 - i / float(steps)) ** 1.6)
        tdraw.line([(cx, cy), (cx + math.cos(a) * R, cy + math.sin(a) * R)],
                   fill=(0, 240, 255, alpha), width=7)
    img = Image.alpha_composite(img.convert("RGBA"), trail).convert("RGB")
    draw = ImageDraw.Draw(img, "RGBA")
    draw.line([(cx, cy), (cx + math.cos(sweep_a) * R, cy + math.sin(sweep_a) * R)],
              fill=(206, 252, 255, 245), width=6)

    # contacts - fewer and bolder than the poster, so they survive at 64px
    blips = [
        (math.radians(-14), 0.66, ALERT, 17),
        (math.radians(52), 0.9, AMBER, 14),
        (math.radians(118), 0.46, CYAN, 12),
        (math.radians(184), 0.78, ALERT, 15),
        (math.radians(248), 0.36, LIME, 11),
        (math.radians(304), 0.86, AMBER, 13),
    ]
    for angle, reach, colour, size in blips:
        bx = cx + math.cos(angle) * R * reach
        by = cy + math.sin(angle) * R * reach
        for ring, alpha in ((size * 4.0, 26), (size * 2.2, 52)):
            draw.ellipse([bx - ring, by - ring, bx + ring, by + ring],
                         fill=(colour[0], colour[1], colour[2], alpha))
        draw.ellipse([bx - size, by - size, bx + size, by + size], fill=colour)

    # decoy mesh nodes on the outer ring
    for i in range(9):
        a = i * (2 * math.pi / 9) - math.pi / 2
        px = cx + math.cos(a) * R * 0.86
        py = cy + math.sin(a) * R * 0.86
        pts = hex_points(px, py, 11)
        draw.line(pts + [pts[0]], fill=(255, 179, 0, 175), width=3)

    # core
    pts = hex_points(cx, cy, 46)
    draw.line(pts + [pts[0]], fill=(0, 240, 255, 240), width=5)
    draw.ellipse([cx - 26, cy - 26, cx + 26, cy + 26], fill=(0, 240, 255, 110))
    draw.ellipse([cx - 12, cy - 12, cx + 12, cy + 12], fill=(210, 252, 255, 250))

    # --- wordmark ----------------------------------------------------------
    title = load_font(MONO_BOLD, 118)
    tracked_center(draw, 500, 772, "DEADBOLT", title, BONE, 15.0)

    draw.line([(300, 928), (700, 928)], fill=(0, 240, 255, 150), width=4)

    cjk = load_font(CJK_BOLD, 54)
    tracked_center(draw, 500, 946, "赛博哨兵", cjk, CYAN, 22.0)

    # --- finishing ---------------------------------------------------------
    arr = np.asarray(img, dtype=np.float32)
    out = arr.copy()
    shift = 3
    out[:, :, 0] = np.roll(arr[:, :, 0], -shift, axis=1)
    out[:, :, 2] = np.roll(arr[:, :, 2], shift, axis=1)
    arr = out

    arr[::3, :, :] *= 0.9

    ys = np.linspace(-1.0, 1.0, H, dtype=np.float32)[:, None]
    xs = np.linspace(-1.0, 1.0, W, dtype=np.float32)[None, :]
    radius = np.sqrt(xs ** 2 + ys ** 2) / math.sqrt(2.0)
    arr *= np.clip(1.0 - 0.5 * radius ** 2.2, 0.0, 1.0)[..., None]

    arr = np.clip(arr, 0, 255).astype(np.uint8)
    base = Image.fromarray(arr, "RGB").resize((OUT_SIZE, OUT_SIZE),
                                              Image.Resampling.LANCZOS)
    base.save(OUT, "PNG", optimize=True)
    size = os.path.getsize(OUT)

    if size > 120 * 1024:
        # Palette + Floydsteenberg dithering: an icon is shown at 64-128 px, and
        # a 24-bit PNG of a gradients-and-glows plate costs ~3x for colour
        # precision nobody can see at that scale.
        base.convert("P", dither=Image.Dither.FLOYDSTEINBERG).save(OUT, "PNG", optimize=True)
        size = os.path.getsize(OUT)

    qa(base)


def qa(reference):
    """Report what was actually written, and how far quantization moved it."""
    image = Image.open(OUT)
    rgb = np.asarray(image.convert("RGB"), dtype=np.float32)
    lum = rgb[:, :, 0] * 0.299 + rgb[:, :, 1] * 0.587 + rgb[:, :, 2] * 0.114
    print("wrote %s  %dx%d  %.1f KB  mode=%s"
          % (OUT, image.size[0], image.size[1], os.path.getsize(OUT) / 1024.0, image.mode))
    print("  ratio            : %.3f" % (image.size[0] / float(image.size[1])))
    print("  mean lum %.1f  p99 %.1f  ink%% %.2f" %
          (lum.mean(), np.percentile(lum, 99), 100 * (lum > 30).mean()))

    ref = np.asarray(reference, dtype=np.float32)
    error = np.abs(rgb - ref).mean()
    print("  quantize error   : %.2f / 255 mean abs" % error)

    def region(name, x0, y0, x1, y1):
        box = lum[y0:y1, x0:x1]
        print("  %-17s ink%%=%5.2f  max=%5.1f" % (name, 100 * (box > 45).mean(), box.max()))

    region("radar", 60, 30, 440, 390)
    region("core", 225, 175, 275, 225)
    region("wordmark", 40, 380, 460, 435)
    region("cjk", 150, 455, 350, 495)

    # An icon has to survive the list view: downscaled to 64 px the mark must
    # still carry contrast, not mush into the background.
    tiny = image.convert("RGB").resice((64, 64), Image.Resampling.LANCZOS) \
        if hasattr(image, "resice") else image.convert("RGB").resize((64, 64), Image.Resampling.LANCZOS)
    small = np.asarray(tiny, dtype=np.float32)
    small_lum = small[:, :, 0] * 0.299 + small[:, :, 1] * 0.587 + small[:, :, 2] * 0.114
    print("  at 64 px         : ink%% %.1f  p99 %.1f  (contrast must stay legible)"
          % (100 * (small_lum > 30).mean(), np.percentile(small_lum, 99)))


if __name__ == "__main__":
    build()
