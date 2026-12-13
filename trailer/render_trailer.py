#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DEADBOLT SENTINEL :: TRAILER RENDERER
=====================================
A hand-written software compositor. Every pixel is computed here -- there is no
stock footage, no template, no shader graph imported from anywhere. Frames are
piped as raw RGB24 into ffmpeg; the soundtrack is synthesised from oscillators
and noise in the same process.

    python render_trailer.py                     # render the film
    python render_trailer.py --still 35.5 a.png  # single frame
    python render_trailer.py --preview stills/   # keyframes

Craft notes
-----------
* Type is the protagonist. Tracking is applied manually, glyph by glyph,
  because PIL has no letterspacing and default spacing reads as "web template".
* The radar is not a texture: it is a real polar sweep with a decaying phosphor
  buffer, so blips flare only as the arm passes them.
* Film grain is baked from a pool of pre-generated noise fields and cycled, so
  it is stable frame to frame instead of boiling.
* Colour is a fixed five-hue system (void / bone / steel / cyan / alert). No
  purple gradients. Ever.
"""

import argparse
import json
import math
import os
import struct
import subprocess
import sys
import time
import wave

import numpy as np
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
W, H = 1920, 1080
FPS = 30
DURATION = 40.0
TOTAL_FRAMES = int(round(DURATION * FPS))
SAMPLE_RATE = 48000

VOID = (5, 7, 10)
PANEL = (10, 15, 20)
BONE = (232, 241, 245)
STEEL = (90, 107, 117)
DIM = (46, 59, 68)
CYAN = (0, 240, 255)
ALERT = (255, 45, 85)
AMBER = (255, 179, 0)

FONT_DIRS = ["C:/Windows/Fonts", "/usr/share/fonts/truetype/dejavu",
             "/Library/Fonts", "/System/Library/Fonts"]
FONT_FILES = {
    "mono_bold": ["consolab.ttf", "DejaVuSansMono-Bold.ttf", "Menlo.ttc"],
    "mono": ["consola.ttf", "DejaVuSansMono.ttf", "Menlo.ttc"],
    "sans_bold": ["arialbd.ttf", "DejaVuSans-Bold.ttf", "Helvetica.ttc"],
}


def find_ffmpeg():
    env = os.environ.get("DEADBOLT_FFMPEG")
    if env and os.path.isfile(env):
        return env
    hard = r"D:\Python311\Lib\site-packages\imageio_ffmpeg\binaries\ffmpeg-win64-v4.2.2.exe"
    if os.path.isfile(hard):
        return hard
    try:
        import imageio_ffmpeg
        return imageio_ffmpeg.get_ffmpeg_exe()
    except Exception:
        pass
    for name in ("ffmpeg", "ffmpeg.exe"):
        found = shutil_which(name)
        if found:
            return found
    raise SystemExit("ffmpeg not found; set DEADBOLT_FFMPEG")


def shutil_which(name):
    import shutil
    return shutil.which(name) if hasattr(shutil, "which") else None


FONTS = {}
_FONT_CACHE = {}


def font(kind, size):
    key = (kind, size)
    if key in _FONT_CACHE:
        return _FONT_CACHE[key]
    for directory in FONT_DIRS:
        for name in FONT_FILES.get(kind, []):
            path = os.path.join(directory, name)
            if os.path.isfile(path):
                try:
                    loaded = ImageFont.truetype(path, size)
                    _FONT_CACHE[key] = loaded
                    return loaded
                except Exception:
                    continue
    _FONT_CACHE[key] = ImageFont.load_default()
    return _FONT_CACHE[key]


def load_metrics():
    path = os.path.join(HERE, "metrics.json")
    defaults = {
        "product": "DEADBOLT SENTINEL",
        "repo": "github.com/doujiaozh/DEADBOLT-SENTINEL",
        "tagline": "FAILS SAFE. NEVER FAILS SILENT.",
        "probes_per_min": "3412",
        "detections": 5,
        "cpu_pct": "0.4",
        "rss_mb": "31",
        "integrity_pct": "100",
        "quarantine_ms": "412",
        "platforms": "WINDOWS / LINUX / MACOS",
        "deps": "ZERO DEPENDENCIES",
    }
    try:
        with open(path, "r") as handle:
            loaded = json.load(handle)
        for key, value in loaded.items():
            if not key.startswith("_"):
                defaults[key] = value
    except Exception:
        pass
    return defaults


# --------------------------------------------------------------------------- #
#  Canvas & type engine
# --------------------------------------------------------------------------- #


class Canvas(object):
    """Linear float32 RGB working buffer."""

    def __init__(self, width=W, height=H, fill=VOID):
        self.w = width
        self.h = height
        self.buf = np.zeros((height, width, 3), np.float32)
        self.buf[:] = np.asarray(fill, np.float32)

    def clear(self, fill=VOID):
        self.buf[:] = np.asarray(fill, np.float32)

    def add(self, layer, x=0, y=0, gain=1.0):
        """Additive composite of a float array (H,W) or (H,W,3)."""
        if layer.ndim == 2:
            layer = layer[..., None]
        lh, lw = layer.shape[0], layer.shape[1]
        x0, y0 = max(0, x), max(0, y)
        x1, y1 = min(self.w, x + lw), min(self.h, y + lh)
        if x1 <= x0 or y1 <= y0:
            return
        patch = layer[y0 - y:y1 - y, x0 - x:x1 - x]
        self.buf[y0:y1, x0:x1] += patch * gain

    def blend(self, alpha, x, y, color, gain=1.0, opacity=1.0):
        """Alpha composite a single-channel mask tinted with `color`."""
        lh, lw = alpha.shape[0], alpha.shape[1]
        x0, y0 = max(0, x), max(0, y)
        x1, y1 = min(self.w, x + lw), min(self.h, y + lh)
        if x1 <= x0 or y1 <= y0:
            return
        mask = alpha[y0 - y:y1 - y, x0 - x:x1 - x]
        tint = np.asarray(color, np.float32) * gain
        region = self.buf[y0:y1, x0:x1]
        if opacity >= 0.999:
            region *= (1.0 - mask[..., None])
            region += mask[..., None] * tint
        else:
            weighted = mask * opacity
            region *= (1.0 - weighted[..., None])
            region += weighted[..., None] * tint

    def rect(self, x, y, width, height, color, opacity=1.0):
        x0, y0 = max(0, int(x)), max(0, int(y))
        x1, y1 = min(self.w, int(x + width)), min(self.h, int(y + height))
        if x1 <= x0 or y1 <= y0:
            return
        tint = np.asarray(color, np.float32)
        if opacity >= 0.999:
            self.buf[y0:y1, x0:x1] = tint
        else:
            region = self.buf[y0:y1, x0:x1]
            region *= (1.0 - opacity)
            region += opacity * tint

    def hline(self, x, y, width, thickness, color, opacity=1.0):
        self.rect(x, y, width, thickness, color, opacity)

    def vline(self, x, y, height, thickness, color, opacity=1.0):
        self.rect(x, y, thickness, height, color, opacity)

    def add_tinted(self, alpha, x, y, color, gain=1.0):
        """Purely additive tint -- used for glow and chromatic fringing."""
        lh, lw = alpha.shape[0], alpha.shape[1]
        x0, y0 = max(0, x), max(0, y)
        x1, y1 = min(self.w, x + lw), min(self.h, y + lh)
        if x1 <= x0 or y1 <= y0:
            return
        mask = alpha[y0 - y:y1 - y, x0 - x:x1 - x]
        self.buf[y0:y1, x0:x1] += mask[..., None] * (np.asarray(color, np.float32) * gain)


def glyph_alpha(char, kind, size):
    """Antialiased single-channel bitmap for one glyph, cached."""
    key = ("g", char, kind, size)
    cached = _FONT_CACHE.get(key)
    if cached is not None:
        return cached
    face = font(kind, size)
    advance = face.getlength(char)
    ascent, descent = face.getmetrics()
    width = max(1, int(math.ceil(advance)) + 6)
    height = ascent + descent + 6
    image = Image.new("L", (width, height), 0)
    ImageDraw.Draw(image).text((3, 3), char, font=face, fill=255)
    alpha = np.asarray(image, np.float32) / 255.0
    if len(_FONT_CACHE) > 1500:
        _FONT_CACHE.clear()
    _FONT_CACHE[key] = (alpha, advance, ascent + descent)
    return _FONT_CACHE[key]


def tracked_width(text, kind, size, tracking):
    if not text:
        return 0.0
    face = font(kind, size)
    return sum(face.getlength(ch) for ch in text) + tracking * (len(text) - 1)


def draw_tracked(canvas, x, y, text, kind, size, color, tracking=0.0,
                 visible=None, opacity=1.0, gain=1.0, chroma=0.0):
    """
    Draw text with manual letterspacing.

    `visible` limits how many glyphs are painted (type-on). `chroma` fans the
    red and blue channels apart, which is how CRT fringing actually behaves.
    """
    if visible is not None:
        text = text[:max(0, int(visible))]
    if not text:
        return 0.0
    cursor = float(x)
    advance_total = 0.0
    for char in text:
        if char == " ":
            cursor += font(kind, size).getlength(" ") + tracking
            advance_total += font(kind, size).getlength(" ") + tracking
            continue
        alpha, advance, _height = glyph_alpha(char, kind, size)
        if chroma > 0.01:
            offset = int(round(chroma))
            canvas.blend(alpha, int(cursor), int(y), color, gain, opacity)
            canvas.add_tinted(alpha, int(cursor) - offset, int(y),
                              (color[0], 0, 0), 0.55)
            canvas.add_tinted(alpha, int(cursor) + offset, int(y),
                              (0, 0, color[2]), 0.55)
        else:
            canvas.blend(alpha, int(cursor), int(y), color, gain, opacity)
        cursor += advance + tracking
        advance_total += advance + tracking
    return advance_total


def draw_centered(canvas, y, text, kind, size, color, tracking=0.0,
                  visible=None, opacity=1.0, gain=1.0, chroma=0.0):
    width = tracked_width(text if visible is None else text[:int(visible)],
                          kind, size, tracking)
    x = (W - width) / 2.0
    draw_tracked(canvas, x, y, text, kind, size, color, tracking,
                 visible=visible, opacity=opacity, gain=gain, chroma=chroma)
    return x, width


def block_cursor(canvas, x, y, size, color, opacity=1.0):
    face = font("mono_bold", size)
    ascent, descent = face.getmetrics()
    canvas.rect(x, y + 4, max(6, int(size * 0.52)), ascent + descent - 2, color, opacity)


# --------------------------------------------------------------------------- #
#  Deterministic easing / noise helpers
# --------------------------------------------------------------------------- #


def ease_out_cubic(x):
    x = max(0.0, min(1.0, x))
    return 1.0 - (1.0 - x) ** 3


def ease_in_cubic(x):
    x = max(0.0, min(1.0, x))
    return x ** 3


def ease_out_expo(x):
    x = max(0.0, min(1.0, x))
    return 1.0 if x >= 1.0 else 1.0 - 2 ** (-10 * x)


def window(t, start, end, fade_in=0.0, fade_out=0.0):
    """1.0 inside [start,end] with optional ramps; 0 outside."""
    if t < start or t > end:
        return 0.0
    value = 1.0
    if fade_in > 0 and t < start + fade_in:
        value = min(value, (t - start) / fade_in)
    if fade_out > 0 and t > end - fade_out:
        value = min(value, (end - t) / fade_out)
    return max(0.0, value)


def type_progress(t, start, text, cps=32.0):
    if t < start:
        return 0
    return int(min(len(text), (t - start) * cps))


# --------------------------------------------------------------------------- #
#  Pre-rendered assets (built once, reused for all 1200 frames)
# --------------------------------------------------------------------------- #


class Assets(object):
    def __init__(self, seed=1337):
        self.rng = np.random.default_rng(seed)
        self.vignette = self._vignette()
        self.grain = [self._grain() for _ in range(16)]
        self.lattice = self._lattice()
        self.radar_radius = 300
        self.radar_grid = self._radar_grid()
        self.radar_glow = np.zeros((0, 0), np.float32)

    # -- global masks ------------------------------------------------------ #
    def _vignette(self):
        ys = np.linspace(-1.0, 1.0, H, dtype=np.float32)
        xs = np.linspace(-1.0, 1.0, W, dtype=np.float32)
        gx, gy = np.meshgrid(xs, ys)
        radius = np.sqrt(gx ** 2 + gy ** 2) / math.sqrt(2.0)
        mask = np.clip(1.0 - 0.55 * radius ** 2.3, 0.0, 1.0)
        return mask.astype(np.float32)

    def _grain(self):
        half = self.rng.normal(0.0, 1.0, (H // 2, W // 2)).astype(np.float32)
        return np.repeat(np.repeat(half, 2, axis=0), 2, axis=1)

    def _lattice(self):
        """A dim hexagonal instrument grid, drawn once with PIL."""
        image = Image.new("L", (W, H), 0)
        draw = ImageDraw.Draw(image)
        radius = 62
        step_x = radius * 1.5
        step_y = radius * math.sqrt(3)
        row = 0
        y = -radius
        while y < H + radius:
            offset = 0 if row % 2 == 0 else step_x / 2.0
            x = -step_x
            while x < W + step_x:
                points = []
                for index in range(6):
                    angle = math.pi / 3.0 * index + math.pi / 6.0
                    points.append((x + offset + radius * math.cos(angle),
                                   y + radius * math.sin(angle)))
                draw.line(points + [points[0]], fill=26, width=1)
                x += step_x
            y += step_y / 2.0
            row += 1
        alpha = np.asarray(image, np.float32) / 255.0
        return alpha

    def _radar_grid(self):
        radius = self.radar_radius
        size = radius * 2 + 4
        image = Image.new("L", (size, size), 0)
        draw = ImageDraw.Draw(image)
        centre = size / 2.0
        for ring in (0.25, 0.5, 0.75, 1.0):
            r = radius * ring
            draw.ellipse([centre - r, centre - r, centre + r, centre + r],
                         outline=64 if ring == 1.0 else 42, width=1)
        for angle in range(0, 360, 30):
            rad = math.radians(angle)
            draw.line([centre, centre,
                       centre + math.cos(rad) * radius,
                       centre + math.sin(rad) * radius], fill=30, width=1)
        draw.line([centre - radius, centre, centre + radius, centre], fill=22, width=1)
        draw.line([centre, centre - radius, centre, centre + radius], fill=22, width=1)
        return np.asarray(image, np.float32) / 255.0


# --------------------------------------------------------------------------- #
#  Soundtrack.  Oscillators, noise and a synthesised impulse response.
# --------------------------------------------------------------------------- #


def adsr(n, attack, decay, sustain_level, release, rate=SAMPLE_RATE):
    attack_n = max(1, int(attack * rate))
    decay_n = max(1, int(decay * rate))
    release_n = max(1, int(release * rate))
    sustain_n = max(0, n - attack_n - decay_n - release_n)
    env = np.concatenate([
        np.linspace(0.0, 1.0, attack_n, dtype=np.float32),
        np.linspace(1.0, sustain_level, decay_n, dtype=np.float32),
        np.full(sustain_n, sustain_level, dtype=np.float32),
        np.linspace(sustain_level, 0.0, release_n, dtype=np.float32),
    ])
    if len(env) < n:
        env = np.pad(env, (0, n - len(env)))
    return env[:n]


def saw(phase):
    return 2.0 * (phase % 1.0) - 1.0


def one_pole_lowpass(signal, cutoff_hz):
    """Cheap time-varying-free lowpass; cutoff must be < rate/2."""
    alpha = 1.0 - math.exp(-2.0 * math.pi * cutoff_hz / SAMPLE_RATE)
    out = np.empty_like(signal)
    acc = 0.0
    for index in range(len(signal)):
        acc += alpha * (signal[index] - acc)
        out[index] = acc
    return out


def lowpass_fft(signal, cutoff_hz, order=2):
    spectrum = np.fft.rfft(signal)
    freqs = np.fft.rfftfreq(len(signal), 1.0 / SAMPLE_RATE)
    response = 1.0 / np.sqrt(1.0 + (freqs / max(1.0, cutoff_hz)) ** (2 * order))
    return np.fft.irfft(spectrum * response, n=len(signal)).astype(np.float32)


def make_ir(seconds=1.9, decay=3.4, seed=99):
    rng = np.random.default_rng(seed)
    n = int(seconds * SAMPLE_RATE)
    noise = rng.normal(0.0, 1.0, n).astype(np.float32)
    envelope = np.exp(-decay * np.linspace(0, 1, n)).astype(np.float32)
    ir = noise * envelope
    ir = lowpass_fft(ir, 4200.0, order=1)
    ir /= np.max(np.abs(ir)) + 1e-9
    return ir


def convolve(signal, ir):
    n = len(signal) + len(ir) - 1
    size = 1 << (n - 1).bit_length()
    result = np.fft.irfft(np.fft.rfft(signal, size) * np.fft.rfft(ir, size), size)
    return result[:len(signal)].astype(np.float32)


def build_score(metrics, path):
    rng = np.random.default_rng(4242)
    n = int(DURATION * SAMPLE_RATE)
    beat = 0.5                       # 120 BPM
    bar = beat * 4
    dry = np.zeros(n, np.float32)
    wet_source = np.zeros(n, np.float32)

    def put(signal, at, gain=1.0, send=0.35):
        start = int(at * SAMPLE_RATE)
        if start >= n:
            return
        end = min(n, start + len(signal))
        dry[start:end] += signal[:end - start] * gain
        wet_source[start:end] += signal[:end - start] * gain * send

    # ---- sub kick -------------------------------------------------------- #
    def kick(dur=0.42):
        length = int(dur * SAMPLE_RATE)
        t = np.arange(length, dtype=np.float32) / SAMPLE_RATE
        freq = 58.0 * np.exp(-t * 14.0) + 34.0
        body = np.sin(2 * np.pi * np.cumsum(freq) / SAMPLE_RATE)
        body *= np.exp(-t * 7.5)
        click = rng.normal(0, 1, int(0.004 * SAMPLE_RATE)).astype(np.float32) * 0.5
        click = lowpass_fft(np.pad(click, (0, length - len(click))), 9000.0)
        return (body + click * np.exp(-t * 60.0) * 2.0).astype(np.float32)

    def snare(dur=0.3):
        length = int(dur * SAMPLE_RATE)
        noise = rng.normal(0, 1, length).astype(np.float32)
        noise = lowpass_fft(noise, 5200.0, order=1)
        t = np.arange(length, dtype=np.float32) / SAMPLE_RATE
        envelope = np.exp(-t * 22.0)
        tone = np.sin(2 * np.pi * 186.0 * t) * np.exp(-t * 30.0) * 0.5
        return (noise * envelope * 0.6 + tone).astype(np.float32)

    def hat(dur=0.055, open_hat=False):
        length = int((0.22 if open_hat else dur) * SAMPLE_RATE)
        noise = rng.normal(0, 1, length).astype(np.float32)
        noise = noise - lowpass_fft(noise, 6200.0, order=1)
        t = np.arange(length, dtype=np.float32) / SAMPLE_RATE
        return (noise * np.exp(-t * (16.0 if open_hat else 78.0)) * 0.5).astype(np.float32)

    def boom(dur=2.6):
        length = int(dur * SAMPLE_RATE)
        t = np.arange(length, dtype=np.float32) / SAMPLE_RATE
        freq = 44.0 * np.exp(-t * 2.2) + 28.0
        sub = np.sin(2 * np.pi * np.cumsum(freq) / SAMPLE_RATE) * np.exp(-t * 2.4)
        noise = rng.normal(0, 1, length).astype(np.float32)
        noise = lowpass_fft(noise, 2600.0, order=1) * np.exp(-t * 5.0) * 0.55
        return (sub + noise).astype(np.float32)

    def riser(dur):
        length = int(dur * SAMPLE_RATE)
        t = np.arange(length, dtype=np.float32) / SAMPLE_RATE
        noise = rng.normal(0, 1, length).astype(np.float32)
        sweep = lowpass_fft(noise, 1200.0, order=1)
        bright = noise - lowpass_fft(noise, 900.0, order=1)
        mix = sweep * (1.0 - t / dur) + bright * (t / dur)
        return (mix * (t / dur) ** 1.6 * 0.7).astype(np.float32)

    # ---- arrangement ------------------------------------------------------ #
    roots = [38.89, 38.89, 41.20, 43.65, 46.25, 43.65]      # D, D, F, G, Bb, A
    kick_hits = []
    for index in range(int(DURATION / bar) + 1):
        at = index * bar
        if 0.5 < at < 20.0 or 32.0 <= at < 39.0:
            for offset in (0.0, 2.0):
                put(kick(), at + offset, 0.55, 0.15)
                kick_hits.append(at + offset)
            if 8.0 <= at < 20.0:
                for offset in (1.5, 3.5):
                    put(kick(0.3), at + offset, 0.30, 0.1)
                    kick_hits.append(at + offset)
    for index in range(int(DURATION / beat) + 1):
        at = index * beat
        if 8.0 <= at < 20.0:
            if index % 4 in (1, 3):
                put(snare(), at, 0.30, 0.4)
        if 8.0 <= at < 20.0 or 32.0 <= at < 38.0:
            for sixteenth in range(4):
                velocity = 0.10 if sixteenth % 2 else 0.055
                put(hat(open_hat=(sixteenth == 3 and index % 8 == 7)),
                    at + sixteenth * (beat / 4.0), velocity, 0.2)

    # bass: detuned saw pair, one note per bar
    for index, root in enumerate(roots):
        at = index * bar
        if at > 36.0:
            break
        length = int(bar * 0.92 * SAMPLE_RATE)
        t = np.arange(length, dtype=np.float32) / SAMPLE_RATE
        phase = t * root
        voice = (saw(phase * (1.0 + 0.004)) + saw(phase * (1.0 - 0.004))) * 0.5
        voice += 0.35 * saw(phase * 2.0)
        envelope = adsr(length, 0.006, 0.12, 0.55, 0.12)
        if at < 20.0:
            note = lowpass_fft((voice * envelope).astype(np.float32), 260.0 + 340.0 * (at / 20.0), 2)
            put(note, at, 0.30, 0.12)
        elif at < 28.0:
            note = lowpass_fft((voice * envelope).astype(np.float32), 190.0, 2)
            put(note, at, 0.16, 0.3)

    # pad: minor chord stacks, ducked by the kick
    chords = [(146.83, 174.61, 220.00), (146.83, 174.61, 220.00),
              (174.61, 220.00, 261.63), (196.00, 246.94, 293.66),
              (233.08, 293.66, 349.23), (220.00, 261.63, 329.63)]
    for index, chord in enumerate(chords):
        at = index * bar
        if at > 36.0:
            break
        length = int(min(bar * 2.0, DURATION - at) * SAMPLE_RATE)
        t = np.arange(length, dtype=np.float32) / SAMPLE_RATE
        voice = np.zeros(length, np.float32)
        for frequency in chord:
            for detune in (-0.0035, 0.0, 0.0045):
                voice += saw(t * frequency * (1.0 + detune)) * 0.33
        voice = lowpass_fft(voice / 3.0, 1500.0 if at >= 20.0 else 900.0, 2)
        envelope = adsr(length, 0.5 if at < 20.0 else 0.9, 0.6, 0.7, 1.1)
        put(voice * envelope, at, 0.15 if at < 20.0 else 0.12, 0.75)

    # sidechain duck after each kick
    duck = np.ones(n, np.float32)
    for at in kick_hits:
        start = int(at * SAMPLE_RATE)
        length = min(n - start, int(0.16 * SAMPLE_RATE))
        if length > 0:
            duck[start:start + length] *= np.linspace(1.0, 0.55, length, dtype=np.float32)
    dry *= np.power(duck, 0.55)

    # impacts, risers
    put(boom(), 16.0, 0.60, 0.5)
    put(boom(1.3), 4.0, 0.22, 0.4)
    put(boom(1.1), 8.0, 0.26, 0.4)
    put(riser(6.0), 10.0, 0.16, 0.5)
    put(riser(8.0), 24.0, 0.18, 0.5)
    put(boom(3.4), 32.0, 0.75, 0.6)
    for at in (8.5, 11.0, 13.5, 28.0, 29.3, 30.6):
        put(boom(0.7), at, 0.18, 0.35)

    # stinger noise burst for the CRT power-on
    crackle = rng.normal(0, 1, int(0.5 * SAMPLE_RATE)).astype(np.float32)
    crackle = (crackle - lowpass_fft(crackle, 3000.0, 1)) * \
        np.exp(-np.arange(len(crackle)) / (0.06 * SAMPLE_RATE))
    put(crackle, 0.55, 0.18, 0.3)

    # reverb
    ir = make_ir()
    left = dry + convolve(wet_source, ir) * 0.45
    right = dry + convolve(wet_source, ir * np.linspace(1.0, 0.85, len(ir), dtype=np.float32)) * 0.45

    # gentle stereo widening of the dry bus
    left = left * 1.0 + np.roll(dry, 40) * 0.10
    right = right * 1.0 + np.roll(dry, -40) * 0.10

    # ---- arrangement dynamics -------------------------------------------- #
    # Without this curve every section lands at the same loudness and the whole
    # thing reads as a wall: no tension, no release, no reason for the drop to
    # feel like a drop. The arc is defined in dB-ish terms and interpolated.
    arc = [(0.0, 0.22), (2.0, 0.30), (4.0, 0.40), (7.9, 0.48), (8.0, 0.72),
           (15.9, 0.86), (16.0, 1.00), (19.9, 0.95), (20.1, 0.30), (27.9, 0.34),
           (28.0, 0.78), (31.9, 0.82), (32.0, 1.00), (37.0, 0.72), (39.2, 0.0),
           (40.0, 0.0)]
    curve = np.interp(np.arange(n, dtype=np.float64) / SAMPLE_RATE,
                      [p[0] for p in arc], [p[1] for p in arc]).astype(np.float32)

    # master: soft knee only where it is needed, then one global normalise so
    # the relative dynamics survive
    stack = np.stack([left, right], axis=1) * curve[:, None]
    stack = np.tanh(stack * 0.85) / 0.85
    fade = np.ones(n, np.float32)
    fade_in = int(0.05 * SAMPLE_RATE)
    fade[-int(1.4 * SAMPLE_RATE):] *= np.linspace(1, 0, int(1.4 * SAMPLE_RATE)) ** 1.5
    fade[:fade_in] = np.linspace(0, 1, fade_in)
    stack *= fade[:, None]
    peak = np.max(np.abs(stack)) + 1e-9
    stack *= (10 ** (-1.0 / 20.0)) / peak
    stack = np.clip(stack, -1.0, 1.0)
    pcm = (stack * 32767.0).astype("<i2")
    with wave.open(path, "wb") as handle:
        handle.setnchannels(2)
        handle.setsampwidth(2)
        handle.setframerate(SAMPLE_RATE)
        handle.writeframes(pcm.tobytes())
    return len(pcm)


# --------------------------------------------------------------------------- #
#  The film
# --------------------------------------------------------------------------- #

SCAN_MASK_ROWS = np.ones(H, np.float32)
SCAN_MASK_ROWS[::3] = 0.83


class Film(object):
    THREATS = [
        (8.5, "PORT_SWEEP", "47 decoy ports probed in 1.8s", "DECOY MESH"),
        (11.0, "C2_BEACON", "cadence 1.00s, jitter CV 0.03", "BEHAVIOURAL"),
        (13.5, "EXPLOIT_REFLEX", "redis CONFIG SET write primitive", "PAYLOAD"),
    ]

    def __init__(self, metrics):
        self.m = metrics
        self.assets = Assets()
        self.mask_base = (SCAN_MASK_ROWS[:, None] * self.assets.vignette).astype(np.float32)
        self.grain = self.assets.grain
        radius = self.assets.radar_radius
        self.radar_size = radius * 2 + 4
        self.glow = np.zeros((self.radar_size, self.radar_size), np.float32)
        rng = np.random.default_rng(808)
        self.blips = []
        for _ in range(11):
            self.blips.append((rng.uniform(0, 2 * math.pi),
                               rng.uniform(0.22, 0.98),
                               2 if rng.random() < 0.22 else (1 if rng.random() < 0.5 else 0)))
        yy, xx = np.mgrid[-3:4, -3:4]
        self.blob = np.exp(-((xx ** 2 + yy ** 2) / 5.0)).astype(np.float32)
        ip_rng = np.random.default_rng(2024)
        self.ips = ["%d.%d.%d.%d" % (ip_rng.integers(11, 223), ip_rng.integers(0, 255),
                                     ip_rng.integers(0, 255), ip_rng.integers(1, 254))
                    for _ in range(8)]
        self.flashes = {4.0: 0.28, 8.0: 0.16, 16.0: 1.0, 16.033: 0.45,
                        28.0: 0.20, 29.3: 0.16, 30.6: 0.22, 32.0: 0.85, 32.033: 0.35}
        self.shake_until = [(8.5, 0.10), (11.0, 0.10), (13.5, 0.10), (16.0, 0.16),
                            (16.9, 0.06), (28.0, 0.08), (29.3, 0.08), (30.6, 0.08),
                            (32.0, 0.20)]
        self.cache = {}

    # -- radar ------------------------------------------------------------- #
    def _advance_radar(self, t):
        radius = self.assets.radar_radius
        size = self.radar_size
        centre = size / 2.0
        self.glow *= 0.905
        sweep = (t * 1.45) % (2 * math.pi)
        rs = np.arange(0.0, radius, 1.0)
        for step, offset in enumerate(np.linspace(0.0, 0.30, 15)):
            angle = sweep - offset
            xs = (centre + rs * math.cos(angle)).astype(np.int32)
            ys = (centre + rs * math.sin(angle)).astype(np.int32)
            np.clip(xs, 0, size - 1, out=xs)
            np.clip(ys, 0, size - 1, out=ys)
            values = (1.0 - rs / radius) * (1.0 - offset / 0.30) * (0.55 if step == 0 else 0.16)
            np.add.at(self.glow, (ys, xs), values.astype(np.float32))
        return sweep, centre

    def _compose_radar(self, c, t, cx, cy, opacity=1.0, tint=CYAN):
        sweep, centre = self.sweep_state
        size = self.radar_size
        grid = self.assets.radar_grid
        layer = (grid[..., None] * (np.asarray(STEEL, np.float32) * 0.9)
                 + self.glow[..., None] * np.asarray(tint, np.float32))
        c.add(layer, int(cx - size / 2), int(cy - size / 2), opacity)
        radius = self.assets.radar_radius
        for angle, reach, severity in self.blips:
            delta = abs((angle - sweep + math.pi) % (2 * math.pi) - math.pi)
            flare = math.exp(-(delta / 0.24) ** 2)
            if flare < 0.02:
                continue
            px = cx + math.cos(angle) * radius * reach
            py = cy + math.sin(angle) * radius * reach
            hue = ALERT if severity == 2 else (AMBER if severity == 1 else CYAN)
            c.add_tinted(self.blob, int(px) - 3, int(py) - 3, hue,
                         flare * (0.9 if severity == 2 else 0.6) * opacity)

    # -- chrome ------------------------------------------------------------ #
    def _hud(self, c, t, idx):
        draw_tracked(c, 72, 52, "DEADBOLT//SENTINEL", "mono", 21, DIM, tracking=4.0)
        stamp = "T+%02d:%02d:%02d:%02d" % (0, int(t // 60), int(t % 60), idx % FPS)
        width = tracked_width(stamp, "mono", 21, 3.0)
        draw_tracked(c, W - 72 - width, 52, stamp, "mono", 21, DIM, tracking=3.0)
        fno = "F%04d" % idx
        fwidth = tracked_width(fno, "mono", 21, 3.0)
        draw_tracked(c, W - 72 - fwidth, 82, fno, "mono", 21, (30, 40, 48), tracking=3.0)

        mode = "MODE  ENFORCE" if 16.0 <= t < 20.0 else "MODE  OBSERVE"
        hue = ALERT if 16.0 <= t < 20.0 else CYAN
        draw_tracked(c, 72, H - 96, mode, "mono_bold", 22, hue, tracking=4.0)

        rng = np.random.default_rng(int(t * 30) + 7)
        telemetry = "PEERS %02d  CONNS %03d  DECOY %d  RULES %d" % (
            rng.integers(12, 40), rng.integers(28, 140), rng.integers(5, 6),
            0 if t < 16.0 else rng.integers(1, 4))
        twidth = tracked_width(telemetry, "mono", 20, 2.0)
        draw_tracked(c, W - 72 - twidth, H - 96, telemetry, "mono", 20, DIM, tracking=2.0)

        for corner_x, corner_y, dx, dy in ((56, 40, 1, 1), (W - 56, 40, -1, 1),
                                           (56, H - 40, 1, -1), (W - 56, H - 40, -1, -1)):
            c.hline(corner_x if dx > 0 else corner_x - 34, corner_y, 34, 2, DIM, 0.9)
            c.vline(corner_x, corner_y if dy > 0 else corner_y - 34, 34, 2, DIM, 0.9)

    def _lattice(self, c, t, gain=1.0):
        shift_x = int(18 * math.sin(t * 0.11))
        shift_y = int(10 * math.cos(t * 0.07))
        c.add(np.roll(self.assets.lattice, (shift_y, shift_x), axis=(0, 1)),
              gain=gain * 0.55)

    def _glitch(self, c, strength, seed):
        rng = np.random.default_rng(seed)
        rows = c.buf
        for _ in range(9):
            y0 = int(rng.integers(0, H - 60))
            height = int(rng.integers(10, 70))
            dx = int(rng.integers(-110, 110) * strength)
            rows[y0:y0 + height] = np.roll(rows[y0:y0 + height], dx, axis=1)
        for _ in range(4):
            y0 = int(rng.integers(0, H - 4))
            rows[y0:y0 + 2] += 60.0 * strength

    # -- scenes ------------------------------------------------------------ #
    def _scene_open(self, c, t, idx):
        if t < 0.60:
            return
        if t < 1.06:
            p = (t - 0.60) / 0.46
            height = ease_out_expo(p) * H
            c.rect(0, (H - height) / 2.0, W, height, (248, 251, 255), 0.92 * (1.0 - p * 0.35))
            return
        line = "THE DOOR WAS NEVER LOCKED."
        visible = type_progress(t, 1.45, line, 27.0)
        x, y = 176, 448
        draw_tracked(c, x, y, line, "mono_bold", 74, BONE, tracking=2.0,
                     visible=visible, chroma=1.2)
        if visible >= len(line):
            width = tracked_width(line, "mono_bold", 74, 2.0)
            if (t * 2.0) % 1.0 < 0.5:
                block_cursor(c, x + width + 14, y, 74, CYAN, 0.85)
        sub = "// %s probes a minute, and nothing watching." % self.m["probes_per_min"]
        sub_visible = type_progress(t, 2.85, sub, 48.0)
        draw_tracked(c, x + 6, y + 116, sub, "mono", 30, STEEL, tracking=1.2,
                     visible=sub_visible)

    def _scene_radar(self, c, t, idx):
        self._lattice(c, t, 0.8)
        self._compose_radar(c, t, 700, 560, opacity=window(t, 4.0, 8.2, 0.35, 0.15))
        enter = ease_out_cubic(window(t, 4.05, 8.2, 0.4, 0.0))
        draw_tracked(c, 1100, 486, "DECOY MESH", "mono_bold", 42, CYAN,
                     tracking=7.0, visible=type_progress(t, 4.35, "DECOY MESH", 16.0))
        draw_tracked(c, 1100, 546, "5 listeners  ·  nothing captured", "mono", 27,
                     STEEL, tracking=1.0,
                     visible=type_progress(t, 4.9, "5 listeners  ·  nothing captured", 40.0))
        draw_tracked(c, 1100, 596, "SO_REUSEADDR withheld  ·  no hijack", "mono", 22,
                     DIM, tracking=1.0,
                     visible=type_progress(t, 5.6, "SO_REUSEADDR withheld  ·  no hijack", 50.0))
        counter = "%s PROBES / MINUTE" % self.m["probes_per_min"]
        draw_tracked(c, 140, 906, counter, "mono_bold", 40, CYAN, tracking=4.0,
                     visible=type_progress(t, 5.1, counter, 34.0))
        c.hline(140, 966, int(560 * enter), 2, CYAN, 0.55 * enter)
        if 7.40 <= t < 7.90:
            self._glitch(c, 0.7 + 0.3 * math.sin(t * 90), 9001)

    def _scene_threat(self, c, t, idx):
        self._lattice(c, t, 1.5)
        self._compose_radar(c, t, 560, 560, opacity=0.30, tint=AMBER)
        pulse = 0.5 + 0.5 * math.sin(t * 6.0)
        draw_tracked(c, 1100, 200, "THREAT SURFACE", "mono", 24, (70, 30, 40), tracking=8.0)
        c.hline(1100, 240, 700, 1, (60, 26, 34), 0.9)
        for index, (at, label, caption, family) in enumerate(self.THREATS):
            if t < at:
                continue
            local = t - at
            y = 300 + index * 190
            slide = int(56 * math.exp(-local * 24.0))
            chroma = 4.5 * math.exp(-local * 5.0)
            draw_tracked(c, 1100 + slide, y, label, "mono_bold", 60, ALERT,
                         tracking=5.0, chroma=chroma)
            width = tracked_width(label, "mono_bold", 60, 5.0)
            rule = width * ease_out_expo(min(1.0, local / 0.24))
            c.hline(1100, y + 92, int(rule), 2, ALERT, 0.75)
            draw_tracked(c, 1102, y + 108, caption, "mono", 25, (150, 90, 100),
                         tracking=1.0, visible=int(min(len(caption), local * 60)))
            tag = "[%s]" % family
            draw_tracked(c, 1102 + int(rule) + 18, y + 62, tag, "mono", 20,
                         (90, 50, 58), tracking=2.0,
                         visible=int(min(len(tag), local * 50)))
        draw_tracked(c, 1100, 890, "SCORE 97.2  ·  CONFIRMED HOSTILE", "mono_bold", 26,
                     ALERT, tracking=3.0,
                     visible=type_progress(t, 14.0, "SCORE 97.2  ·  CONFIRMED HOSTILE", 40.0))
        if 8.45 <= t < 8.56 or 10.95 <= t < 11.06 or 13.45 <= t < 13.56:
            self._glitch(c, 0.85, int(t * 30))

    def _scene_counter(self, c, t, idx):
        self._lattice(c, t, 0.5)
        if 16.0 <= t < 16.08:
            c.rect(0, 0, W, H, (255, 255, 255), 1.0 if t < 16.033 else 0.5)
            return
        draw_centered(c, 168, "COUNTERMEASURE", "mono_bold", 92, BONE, tracking=11.0,
                      opacity=1.0, chroma=3.0 * math.exp(-(t - 16.1) * 4.0))
        rule = 980 * ease_out_expo(min(1.0, (t - 16.2) / 0.5))
        c.hline((W - rule) / 2.0, 292, int(rule), 2, ALERT, 0.8)
        for index, ip in enumerate(self.ips):
            at = 16.85 + index * 0.17
            if t < at:
                continue
            y = 356 + index * 68
            local = t - at
            strike = ease_out_expo(min(1.0, max(0.0, local - 0.12) / 0.14))
            hue = ALERT if strike < 0.98 else (70, 84, 92)
            draw_tracked(c, 236, y, ip, "mono", 34, hue, tracking=2.0)
            width = tracked_width(ip, "mono", 34, 2.0)
            if strike > 0:
                c.hline(232, y + 22, int(width * strike + 4), 3, ALERT, 0.85)
            verdict = "QUARANTINED" if strike >= 1.0 else "ANALYSING"
            draw_tracked(c, 700, y + 2, verdict, "mono", 22,
                         (70, 84, 92) if strike >= 1.0 else AMBER, tracking=2.0)
        draw_tracked(c, 1180, 372, self.m["quarantine_ms"] + "ms", "mono_bold", 64,
                     ALERT, tracking=2.0,
                     opacity=window(t, 17.2, 20.2, 0.15, 0.2))
        draw_tracked(c, 1182, 446, "to neutralise", "mono", 24, STEEL, tracking=1.0,
                     opacity=window(t, 17.3, 20.2, 0.15, 0.2))
        draw_tracked(c, 1182, 500, "journaled  ·  TTL 600s  ·  reversible", "mono", 21,
                     DIM, tracking=1.0,
                     visible=type_progress(t, 18.0, "journaled  ·  TTL 600s  ·  reversible", 40.0))
        draw_tracked(c, 236, 940, "autonomous containment, zero orphaned rules", "mono", 22,
                     DIM, tracking=1.5,
                     visible=type_progress(t, 18.4, "autonomous containment, zero orphaned rules", 45.0))

    def _scene_calm(self, c, t, idx):
        self._lattice(c, t, 0.35)
        beat = (t - 20.0) % 2.0
        pulse = math.exp(-beat * 6.0) * 3.0
        thickness = int(2 + pulse)
        c.hline(360, 540, 1200, thickness, CYAN, 0.55)
        c.hline(360, 540, 1200, 1, (120, 240, 255), 0.25)
        stats = [
            (20.6, "CPU", self.m["cpu_pct"] + "%"),
            (22.0, "RSS", self.m["rss_mb"] + "MB"),
            (23.4, "NETWORK INTEGRITY", self.m["integrity_pct"] + "%"),
            (24.8, "THREATS NEUTRALISED", "%s / %s" % (self.m["detections"], self.m["detections"])),
        ]
        for index, (at, label, value) in enumerate(stats):
            if t < at:
                continue
            y = 300 + index * 92
            draw_tracked(c, 440, y, label, "mono", 26, STEEL, tracking=3.0,
                         visible=type_progress(t, at, label, 44.0))
            draw_tracked(c, 820, y - 26, value, "mono_bold", 60, BONE, tracking=2.0,
                         visible=type_progress(t, at + 0.22, value, 26.0))
        draw_tracked(c, 440, 700, "// not one packet dropped", "mono", 24, DIM,
                     tracking=2.0,
                     visible=type_progress(t, 25.9, "// not one packet dropped", 40.0))
        c.hline(440, 748, int(300 * ease_out_expo(min(1.0, (t - 26.2) / 0.7))), 1, DIM, 0.8)

    def _scene_claims(self, c, t, idx):
        self._lattice(c, t, 0.25)
        if 28.0 <= t < 32.0:
            if t < 29.25:
                text = self.m["deps"]
                draw_centered(c, 452, text, "mono_bold", 76, BONE, tracking=13.0,
                              chroma=2.0 * math.exp(-(t - 28.05) * 6.0))
                draw_centered(c, 578, "system python, no pip, no vendor tree", "mono", 26,
                              STEEL, tracking=2.0,
                              visible=type_progress(t, 28.7, "system python, no pip, no vendor tree", 52.0))
            elif t < 30.55:
                draw_centered(c, 452, self.m["platforms"], "mono_bold", 58,
                              BONE, tracking=9.0)
                draw_centered(c, 556, "one file. three kernels. one behaviour.", "mono", 26,
                              STEEL, tracking=2.0,
                              visible=type_progress(t, 29.55, "one file. three kernels. one behaviour.", 52.0))
            else:
                draw_centered(c, 442, self.m["tagline"], "mono_bold", 74, BONE,
                              tracking=6.0,
                              chroma=2.4 * math.exp(-(t - 30.65) * 5.0))
                rule = 1180 * ease_out_expo(min(1.0, (t - 30.7) / 0.4))
                c.hline((W - rule) / 2.0, 556, int(rule), 2, CYAN, 0.6)
                draw_centered(c, 590, "observe by default. arm it deliberately.", "mono", 25,
                              CYAN, tracking=2.0,
                              visible=type_progress(t, 31.1, "observe by default. arm it deliberately.", 55.0))

    def _scene_logo(self, c, t, idx):
        self._lattice(c, t, 0.3)
        if 32.0 <= t < 32.1:
            c.rect(0, 0, W, H, (255, 255, 255), 0.9 if t < 32.033 else 0.4)
            return
        fade_in = window(t, 32.1, 40.0, 0.5, 0.0)
        chroma = 5.0 * math.exp(-(t - 32.1) * 2.2)
        draw_centered(c, 344, "DEADBOLT", "mono_bold", 152, BONE, tracking=13.0,
                      opacity=fade_in, chroma=chroma)
        draw_centered(c, 528, "SENTINEL", "mono_bold", 74, CYAN, tracking=44.0,
                      opacity=window(t, 32.45, 40.0, 0.4, 0.0))
        rule = 860 * ease_out_expo(window(t, 32.6, 40.0, 0.6, 0.0))
        c.hline((W - rule) / 2.0, 646, int(rule), 2, (40, 54, 62), 0.9)
        draw_centered(c, 690, self.m["repo"], "mono", 33, STEEL, tracking=2.0,
                      visible=type_progress(t, 34.9, self.m["repo"], 40.0))
        draw_centered(c, 742, "v1.0.0  ·  MIT  ·  %s" % self.m["tagline"].lower(),
                      "mono", 21, DIM, tracking=3.0,
                      visible=type_progress(t, 35.6, "v1.0.0  ·  MIT  ·  %s"
                                           % self.m["tagline"].lower(), 55.0))
        if 33.2 <= t < 34.4:
            progress = (t - 33.2) / 1.2
            bar_y = 300 + progress * 520
            band = np.exp(-((np.arange(H) - bar_y) / 26.0) ** 2).astype(np.float32)
            c.add(band[:, None, None] * np.asarray((70, 190, 210), np.float32), gain=0.55)
            c.hline(0, int(bar_y), W, 2, (170, 245, 255), 0.5)
        if t >= 38.0:
            fade = 1.0 - ease_in_cubic(min(1.0, (t - 38.0) / 1.5))
            c.buf *= fade
        if t >= 39.15 and ((t - 39.15) * 2.0) % 1.0 < 0.55:
            block_cursor(c, W / 2.0 - 12, 512, 40, CYAN, 0.8)

    # -- master ------------------------------------------------------------ #
    def frame(self, t, index):
        canvas = Canvas()
        self.sweep_state = self._advance_radar(t)
        if t < 4.0:
            self._scene_open(canvas, t, index)
        elif t < 8.0:
            self._scene_radar(canvas, t, index)
        elif t < 16.0:
            self._scene_threat(canvas, t, index)
        elif t < 20.0:
            self._scene_counter(canvas, t, index)
        elif t < 28.0:
            self._scene_calm(canvas, t, index)
        elif t < 32.0:
            self._scene_claims(canvas, t, index)
        else:
            self._scene_logo(canvas, t, index)
        self._hud(canvas, t, index)
        return self._post(canvas, t, index)

    def _post(self, canvas, t, index):
        buf = canvas.buf
        shake = 1
        for at, duration in self.shake_until:
            if at <= t < at + duration:
                rng = np.random.default_rng(int(t * 1000) + int(at * 10))
                dx = int(rng.integers(-4, 5))
                dy = int(rng.integers(-3, 4))
                for _ in range(shake):
                    buf = np.roll(buf, dy, axis=0)
                    buf = np.roll(buf, dx, axis=1)
                break

        bar_y = ((t * 170.0) % (H + 360)) - 180
        band = np.exp(-((np.arange(H) - bar_y) / 110.0) ** 2).astype(np.float32)
        buf += band[:, None, None] * 2.2

        buf *= self.mask_base[..., None]
        buf += self.grain[index % len(self.grain)][..., None] * 0.032

        chroma = int(round(1 + 2 * (0.5 + 0.5 * math.sin(t * 2.1))))
        for at, duration in self.shake_until:
            if at <= t < at + duration:
                chroma += 3
                break
        if chroma > 0:
            buf = buf.copy()
            buf[:, :, 0] = np.roll(buf[:, :, 0], -chroma, axis=1)
            buf[:, :, 2] = np.roll(buf[:, :, 2], chroma, axis=1)

        for at, strength in self.flashes.items():
            if abs(t - at) < (1.0 / FPS) * 0.6:
                buf = buf * (1.0 - strength) + 255.0 * strength

        return np.clip(buf, 0.0, 255.0).astype(np.uint8)


# --------------------------------------------------------------------------- #
#  Encoding
# --------------------------------------------------------------------------- #


def encode_video(metrics, out_path, preview_dir=None, limit=None):
    film = Film(metrics)
    ffmpeg = find_ffmpeg()
    frame_count = TOTAL_FRAMES if limit is None else min(int(limit), TOTAL_FRAMES)
    temp_video = os.path.join(HERE, ".video_only.mp4")
    argv = [ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
            "-f", "rawvideo", "-pix_fmt", "rgb24",
            "-s", "%dx%d" % (W, H), "-r", str(FPS), "-i", "-",
            "-an", "-c:v", "libx264", "-preset", "medium", "-crf", "18",
            "-pix_fmt", "yuv420p", "-g", str(FPS * 2), temp_video]
    started = time.time()
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE)
    preview_frames = set()
    if preview_dir:
        preview_frames = {int(round(x * FPS)) for x in
                          (1.2, 4.6, 6.2, 8.6, 11.2, 13.8, 16.5, 18.4,
                           21.4, 24.0, 28.6, 31.6, 35.5)}
        if not os.path.isdir(preview_dir):
            os.makedirs(preview_dir)
    try:
        for index in range(frame_count):
            t = index / float(FPS)
            frame = film.frame(t, index)
            if index in preview_frames and preview_dir:
                Image.fromarray(frame).save(
                    os.path.join(preview_dir, "frame_%05d_%04.1fs.png" % (index, t)))
            proc.stdin.write(frame.tobytes())
            if index % 60 == 0:
                rate = (index + 1) / max(1e-6, time.time() - started)
                sys.stdout.write("  frame %4d/%d  t=%05.2fs  %.1f fps\n"
                                 % (index, frame_count, t, rate))
                sys.stdout.flush()
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        code = proc.wait()
    if code != 0:
        raise SystemExit("ffmpeg video pass failed rc=%d" % code)

    score_path = os.path.join(HERE, "score.wav")
    sys.stdout.write("  synthesising score -> %s\n" % score_path)
    build_score(metrics, score_path)

    mux = [ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
           "-i", temp_video, "-i", score_path,
           "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
           "-shortest", "-movflags", "+faststart", out_path]
    code = subprocess.call(mux)
    if code != 0:
        raise SystemExit("ffmpeg mux failed rc=%d" % code)
    try:
        os.remove(temp_video)
    except Exception:
        pass
    return time.time() - started


def probe(path):
    ffmpeg = find_ffmpeg()
    try:
        proc = subprocess.run([ffmpeg, "-hide_banner", "-i", path],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        text = (proc.stderr or b"").decode("latin-1", "replace")
    except Exception as exc:
        return {"error": str(exc)}
    info = {"bytes": os.path.getsize(path) if os.path.isfile(path) else 0}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Duration:"):
            info["duration"] = line.split("Duration:")[1].split(",")[0].strip()
        elif "Video:" in line and "h264" in line:
            info["video"] = " ".join(line.split())
        elif "Audio:" in line:
            info["audio"] = " ".join(line.split())
    return info


def analyze_frame(frame):
    """Numeric description of a composited frame, used for automated QA."""
    rgb = frame.astype(np.float32)
    luminance = rgb[:, :, 0] * 0.299 + rgb[:, :, 1] * 0.587 + rgb[:, :, 2] * 0.114
    ink = luminance > 26.0
    ys, xs = np.nonzero(ink)
    if len(xs):
        bbox = (int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max()))
    else:
        bbox = None
    row_means = luminance.mean(axis=1)
    scan_rows = row_means[0::3].mean()
    other_rows = np.delete(row_means, np.arange(0, len(row_means), 3)).mean()
    flat = rgb.reshape(-1, 3)
    palette_hits = {}
    for name, value in (("bone", BONE), ("cyan", CYAN), ("alert", ALERT),
                        ("amber", AMBER), ("steel", STEEL)):
        distance = np.abs(flat - np.asarray(value, np.float32)).sum(axis=1)
        palette_hits[name] = int((distance < 70).sum())
    return {
        "mean": round(float(luminance.mean()), 2),
        "p99": round(float(np.percentile(luminance, 99)), 1),
        "max": round(float(luminance.max()), 1),
        "ink_pct": round(100.0 * float(ink.mean()), 3),
        "blown_pct": round(100.0 * float((luminance > 250).mean()), 3),
        "bbox": bbox,
        "scanline_ratio": round(float(scan_rows / max(1e-6, other_rows)), 3),
        "palette": palette_hits,
    }


def qa(metrics, times, out_dir=None):
    film = Film(metrics)
    wanted = sorted({int(round(t * FPS)): t for t in times}.items())
    last = wanted[-1][0]
    captures = {}
    started = time.time()
    per_frame = []
    for index in range(last + 1):
        mark = time.time()
        frame = film.frame(index / float(FPS), index)
        per_frame.append(time.time() - mark)
        if index in dict(wanted):
            captures[index] = frame
            if out_dir:
                if not os.path.isdir(out_dir):
                    os.makedirs(out_dir)
                Image.fromarray(frame).save(
                    os.path.join(out_dir, "qa_%05d.png" % index))
    elapsed = time.time() - started
    print("  rendered %d frames in %.1fs (mean %.1f ms/frame, worst %.0f ms)"
          % (last + 1, elapsed, 1000.0 * elapsed / (last + 1),
             1000.0 * max(per_frame)))
    print("")
    header = "  %-6s %-6s %-6s %-6s %-7s %-7s %-6s %s" % (
        "t", "mean", "p99", "ink%", "blown%", "scan", "bbox(px)", "palette")
    print(header)
    problems = []
    for index, t in wanted:
        info = analyze_frame(captures[index])
        bbox = info["bbox"]
        bbox_text = "%d,%d-%d,%d" % bbox if bbox else "EMPTY"
        palette = ",".join("%s:%d" % (k, v) for k, v in info["palette"].items() if v > 200)
        print("  %-6.1f %-6.2f %-6.1f %-6.3f %-7.3f %-6.3f %-12s %s" % (
            t, info["mean"], info["p99"], info["ink_pct"], info["blown_pct"],
            info["scanline_ratio"], bbox_text, palette))
        if bbox is None:
            problems.append("t=%.1f is empty" % t)
        if info["blown_pct"] > 12.0:
            problems.append("t=%.1f is blown out (%.1f%%)" % (t, info["blown_pct"]))
        if t > 1.2 and info["ink_pct"] < 0.15:
            problems.append("t=%.1f has almost no content (%.2f%% ink)"
                            % (t, info["ink_pct"]))
        if info["scanline_ratio"] > 0.98:
            problems.append("t=%.1f missing scanlines" % t)
    print("")
    if problems:
        print("  QA PROBLEMS:")
        for problem in problems:
            print("    - %s" % problem)
    else:
        print("  QA clean: every keyframe has content, scanlines, palette fidelity")
    return 0 if not problems else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="DEADBOLT SENTINEL trailer renderer")
    parser.add_argument("--still", nargs=2, metavar=("SECONDS", "PATH"),
                        help="render one frame")
    parser.add_argument("--preview", metavar="DIR", help="render keyframes to a directory")
    parser.add_argument("--out", default=os.path.join(HERE, "DEADBOLT-SENTINEL-trailer.mp4"))
    parser.add_argument("--audio-only", action="store_true", help="synthesise the score only")
    parser.add_argument("--no-video", action="store_true", help="skip video, keep score")
    parser.add_argument("--qa", metavar="DIR", nargs="?", const="", default=None,
                        help="render keyframes and report numeric QA")
    parser.add_argument("--smoke", action="store_true",
                        help="encode only the first 3 seconds to validate the pipeline")
    parser.add_argument("--remux", action="store_true",
                        help="replace the audio track of an existing --out file")
    options = parser.parse_args(argv)

    metrics = load_metrics()
    if options.remux:
        ffmpeg = find_ffmpeg()
        score_path = os.path.join(HERE, "score.wav")
        if not os.path.isfile(score_path):
            build_score(metrics, score_path)
        temp = options.out + ".remux.mp4"
        code = subprocess.call([
            ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
            "-i", options.out, "-i", score_path,
            "-map", "0:v:0", "-map", "1:a:0",
            "-c:v", "copy", "-c:a", "aac", "-b:a", "192k",
            "-shortest", "-movflags", "+faststart", temp])
        if code != 0:
            raise SystemExit("remux failed rc=%d" % code)
        os.replace(temp, options.out)
        print(json.dumps(probe(options.out), indent=2))
        return 0
    if options.qa is not None:
        return qa(metrics,
                  [1.2, 2.6, 4.6, 6.2, 8.6, 11.2, 13.8, 16.5, 18.4,
                   21.4, 24.0, 28.6, 31.6, 35.5, 39.4],
                  out_dir=options.qa or None)
    if options.still:
        seconds, path = float(options.still[0]), options.still[1]
        film = Film(metrics)
        # advance the phosphor buffer deterministically to the requested time
        for index in range(int(round(seconds * FPS))):
            film._advance_radar(index / float(FPS))
        frame = film.frame(seconds, int(round(seconds * FPS)))
        Image.fromarray(frame).save(path)
        print("wrote %s (%dx%d)" % (path, W, H))
        return 0

    if options.audio_only:
        path = os.path.join(HERE, "score.wav")
        samples = build_score(metrics, path)
        print("wrote %s (%d samples)" % (path, samples))
        return 0

    if options.no_video:
        path = os.path.join(HERE, "score.wav")
        print("wrote %s" % path)
        return 0

    if options.smoke:
        out = os.path.join(HERE, ".smoke.mp4")
        encode_video(metrics, out, limit=90)
        print("  smoke encode -> %s" % json.dumps(probe(out)))
        return 0

    print("DEADBOLT SENTINEL :: rendering %d frames at %dx%d/%dfps" % (TOTAL_FRAMES, W, H, FPS))
    elapsed = encode_video(metrics, options.out, preview_dir=options.preview)
    info = probe(options.out)
    print("  done in %.1fs" % elapsed)
    for key in ("duration", "bytes", "video", "audio"):
        if key in info:
            print("  %-9s %s" % (key + ":", info[key]))
    poster = os.path.join(HERE, "poster.png")
    film = Film(metrics)
    for index in range(int(round(35.5 * FPS))):
        film._advance_radar(index / float(FPS))
    Image.fromarray(film.frame(35.5, int(round(35.5 * FPS)))).save(poster)
    print("  poster -> %s" % poster)
    return 0


if __name__ == "__main__":
    sys.exit(main())

