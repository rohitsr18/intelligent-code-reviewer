#!/usr/bin/env python3
"""Generates transparent CodeClap brand icons (SVG + 512x512 & 1024x1024 RGBA PNGs).

Pure Python stdlib (struct + zlib) — zero external dependencies required.
"""

import math
import struct
import zlib
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "resources"

ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="1024" height="1024">
  <defs>
    <linearGradient id="l" x1="6" y1="22" x2="36" y2="56" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#2dd4bf"/>
      <stop offset="52%" stop-color="#0d9488"/>
      <stop offset="100%" stop-color="#0284c7"/>
    </linearGradient>
    <linearGradient id="r" x1="58" y1="22" x2="28" y2="56" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="50%" stop-color="#2563eb"/>
      <stop offset="100%" stop-color="#4f46e5"/>
    </linearGradient>
    <linearGradient id="lens" x1="32" y1="26" x2="32" y2="53" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#f0fdfa"/>
      <stop offset="55%" stop-color="#e0f2fe"/>
      <stop offset="100%" stop-color="#bae6fd"/>
    </linearGradient>
  </defs>
  <g transform="translate(0 -0.5)">
    <path d="M 19.2 10.6 C 18.6 9.3 20.3 8.0 21.6 8.9 L 26.8 16.0 C 27.3 16.8 26.9 17.9 26.1 18.2 L 25.1 18.6 C 24.3 18.9 23.3 18.5 22.9 17.6 Z" fill="#14b8a6"/>
    <path d="M 29.8 6.4 C 30.1 4.9 33.9 4.9 34.2 6.4 L 33.6 15.2 C 33.5 16.2 32.7 16.9 32.0 16.9 C 31.3 16.9 30.5 16.2 30.4 15.2 Z" fill="#0ea5e9"/>
    <path d="M 42.4 8.9 C 43.7 8.0 45.4 9.3 44.8 10.6 L 41.1 17.6 C 40.7 18.5 39.7 18.9 38.9 18.6 L 37.9 18.2 C 37.1 17.9 36.7 16.8 37.2 16.0 Z" fill="#6366f1"/>
    <path fill-rule="evenodd" fill="url(#l)" d="M 27.2 22.8 C 34.0 25.8 39.2 31.8 39.2 39.4 C 39.2 47.0 34.0 53.0 27.2 56.0 C 23.7 57.5 19.7 56.6 17.1 54.4 L 6.4 44.2 C 3.4 41.5 3.4 37.1 6.4 34.4 L 17.1 24.4 C 19.7 22.1 23.7 21.3 27.2 22.8 Z M 23.5 29.6 L 13.0 39.3 L 23.5 49.0 C 27.4 44.2 27.4 34.4 23.5 29.6 Z"/>
    <path fill-rule="evenodd" fill="url(#r)" d="M 36.8 22.8 C 30.0 25.8 24.8 31.8 24.8 39.4 C 24.8 47.0 30.0 53.0 36.8 56.0 C 40.3 57.5 44.3 56.6 46.9 54.4 L 57.6 44.2 C 60.6 41.5 60.6 37.1 57.6 34.4 L 46.9 24.4 C 44.3 22.1 40.3 21.3 36.8 22.8 Z M 40.5 29.6 L 51.0 39.3 L 40.5 49.0 C 36.6 44.2 36.6 34.4 40.5 29.6 Z"/>
  </g>
</svg>
"""


def _chunk(tag: bytes, data: bytes) -> bytes:
    return (
        struct.pack(">I", len(data))
        + tag
        + data
        + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    )


def _lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * max(0.0, min(1.0, t))


def _dist_seg(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx, dy = x2 - x1, y2 - y1
    l2 = dx * dx + dy * dy
    if l2 == 0:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / l2))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


def _render_png(size: int) -> bytes:
    rows = bytearray()
    for y in range(size):
        rows.append(0)
        ny = (y + 0.5) / size * 64.0
        for x in range(size):
            nx = (x + 0.5) / size * 64.0
            # Symmetric transparent-background CodeClap chevron-palm mark + 3 spark rays
            d_left = min(
                _dist_seg(nx, ny, 10.5, 39.0, 23.0, 26.8),
                _dist_seg(nx, ny, 10.5, 39.0, 23.0, 51.2),
            )
            d_right = min(
                _dist_seg(nx, ny, 53.5, 39.0, 41.0, 26.8),
                _dist_seg(nx, ny, 53.5, 39.0, 41.0, 51.2),
            )
            d_ray_l = _dist_seg(nx, ny, 21.5, 10.5, 25.0, 17.0)
            d_ray_c = _dist_seg(nx, ny, 32.0, 7.0, 32.0, 15.5)
            d_ray_r = _dist_seg(nx, ny, 42.5, 10.5, 39.0, 17.0)

            alpha = 0.0
            r = g = b = 0.0
            hit_l = d_left < 4.5
            hit_r = d_right < 4.5
            if hit_l and hit_r:
                # Subtle overlap lens highlight
                alpha, r, g, b = 0.96, 224.0, 242.0, 254.0
            elif d_left < 4.5:
                alpha = max(0.0, min(1.0, (4.5 - d_left) * 2.2))
                t = (nx - 6.0) / 26.0
                r, g, b = _lerp(45, 2, t), _lerp(212, 132, t), _lerp(191, 199, t)
            elif d_right < 4.5:
                alpha = max(0.0, min(1.0, (4.5 - d_right) * 2.2))
                t = (nx - 32.0) / 26.0
                r, g, b = _lerp(56, 79, t), _lerp(189, 70, t), _lerp(248, 229, t)
            elif d_ray_l < 2.2:
                alpha = max(0.0, min(1.0, (2.2 - d_ray_l) * 2.4))
                r, g, b = 20.0, 184.0, 166.0
            elif d_ray_c < 2.2:
                alpha = max(0.0, min(1.0, (2.2 - d_ray_c) * 2.4))
                r, g, b = 14.0, 165.0, 233.0
            elif d_ray_r < 2.2:
                alpha = max(0.0, min(1.0, (2.2 - d_ray_r) * 2.4))
                r, g, b = 99.0, 102.0, 241.0

            rows.extend((int(r), int(g), int(b), int(alpha * 255)))

    raw = bytes(rows)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw, 6))
        + _chunk(b"IEND", b"")
    )


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "icon.svg").write_text(ICON_SVG, encoding="utf-8")
    (OUT_DIR / "icon-512.png").write_bytes(_render_png(512))
    (OUT_DIR / "icon-1024.png").write_bytes(_render_png(1024))
    print(f"Generated icons in {OUT_DIR}")


if __name__ == "__main__":
    main()
