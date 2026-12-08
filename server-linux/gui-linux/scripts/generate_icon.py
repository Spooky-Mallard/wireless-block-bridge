#!/usr/bin/env python3
"""Generates obsidian + cyan wireless-over-SSD SVG and 256x256 PNG app icons."""

import math
import os
import struct
import sys
import zlib


def write_png_rgba(path: str, width: int, height: int, pixels: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 4
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        raw_rows.extend(pixels[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(raw_rows), level=9)

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", ihdr))
        f.write(chunk(b"IDAT", compressed))
        f.write(chunk(b"IEND", b""))


def rounded_box_sdf(px: float, py: float, cx: float, cy: float, half_w: float, half_h: float, radius: float) -> float:
    dx = abs(px - cx) - (half_w - radius)
    dy = abs(py - cy) - (half_h - radius)
    return math.hypot(max(dx, 0.0), max(dy, 0.0)) + min(max(dx, dy), 0.0) - radius


def blend(dst: tuple[float, float, float, float], src: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    sr, sg, sb, sa = src
    dr, dg, db, da = dst
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-6:
        return (0.0, 0.0, 0.0, 0.0)
    r = (sr * sa + dr * da * (1.0 - sa)) / out_a
    g = (sg * sa + dg * da * (1.0 - sa)) / out_a
    b = (sb * sa + db * da * (1.0 - sa)) / out_a
    return (r, g, b, out_a)


def sample_pixel(fx: float, fy: float, size: float) -> tuple[float, float, float, float]:
    # Outer obsidian squircle (#141C29 -> #0A0F17)
    inset = size * 0.06
    half = (size - inset * 2.0) * 0.5
    radius = size * 0.22
    bg_d = rounded_box_sdf(fx, fy, size * 0.5, size * 0.5, half, half, radius)
    if bg_d >= 0.75:
        return (0.0, 0.0, 0.0, 0.0)

    bg_alpha = max(0.0, min(1.0, 0.75 - bg_d))
    grad_t = (fx + fy) / (2.0 * size)
    r = 20.0 * (1.0 - grad_t) + 10.0 * grad_t
    g = 28.0 * (1.0 - grad_t) + 15.0 * grad_t
    b = 41.0 * (1.0 - grad_t) + 23.0 * grad_t

    # Radial cyan glow near upper center
    glow_d = min(1.0, math.hypot(fx - size * 0.5, fy - size * 0.35) / (size * 0.48))
    glow = ((1.0 - glow_d) ** 2) * 0.28
    r += 56.0 * glow
    g += 189.0 * glow
    b += 248.0 * glow
    col = (min(255.0, r), min(255.0, g), min(255.0, b), bg_alpha)

    # Outer cyan hairline border
    border_dist = abs(bg_d + size * 0.006)
    border_w = size * 0.010
    if border_dist < border_w:
        ba = (1.0 - border_dist / border_w) * 0.55 * bg_alpha
        col = blend(col, (56.0, 189.0, 248.0, ba))

    # SSD chassis near lower half
    ssd_cx = size * 0.5
    ssd_cy = size * 0.68
    ssd_hw = size * 0.27
    ssd_hh = size * 0.10
    ssd_r = size * 0.042
    ssd_d = rounded_box_sdf(fx, fy, ssd_cx, ssd_cy, ssd_hw, ssd_hh, ssd_r)
    if ssd_d < 1.0:
        sa = max(0.0, min(1.0, 1.0 - ssd_d))
        col = blend(col, (34.0, 44.0, 59.0, sa))
    ssd_edge = abs(ssd_d)
    edge_w = size * 0.011
    if ssd_edge < edge_w:
        ea = max(0.0, min(1.0, 1.0 - ssd_edge / edge_w)) * 0.85
        col = blend(col, (240.0, 246.0, 252.0, ea))

    # Drive LED dot (green #3FB950)
    led_cx = ssd_cx - ssd_hw + size * 0.075
    led_cy = ssd_cy
    led_r = size * 0.023
    led_d = math.hypot(fx - led_cx, fy - led_cy) - led_r
    if led_d < 0.8:
        la = max(0.0, min(1.0, 0.8 - led_d))
        col = blend(col, (0x3F, 0xB9, 0x50, la))

    # Subtle drive slot bars on right side of SSD
    slot_d = rounded_box_sdf(fx, fy, ssd_cx + ssd_hw * 0.36, ssd_cy, size * 0.09, size * 0.012, size * 0.008)
    if slot_d < 0.7:
        sla = max(0.0, min(1.0, 0.7 - slot_d)) * 0.45
        col = blend(col, (139.0, 148.0, 158.0, sla))

    # Wireless signal arcs above SSD
    arc_cx = size * 0.5
    arc_cy = size * 0.55
    adx = fx - arc_cx
    ady = arc_cy - fy  # positive upwards
    angle = math.atan2(adx, ady)  # 0 at straight up
    dist = math.hypot(adx, ady)
    half_span = math.radians(50.0)
    half_thick = size * 0.018

    for idx, mult in enumerate((0.14, 0.24, 0.34)):
        arc_r = size * mult
        if abs(angle) <= half_span:
            d_arc = abs(dist - arc_r) - half_thick
        else:
            # Rounded cap distance
            end_ang = half_span if angle >= 0 else -half_span
            ex = arc_cx + arc_r * math.sin(end_ang)
            ey = arc_cy - arc_r * math.cos(end_ang)
            d_arc = math.hypot(fx - ex, fy - ey) - half_thick

        if d_arc < 0.8:
            aa = max(0.0, min(1.0, 0.8 - d_arc)) * (1.0 - idx * 0.14)
            col = blend(col, (56.0, 189.0, 248.0, aa))

    return col


def render_png_256(out_path: str) -> None:
    size = 256
    buf = bytearray(size * size * 4)
    # 2x2 supersampling for crisp anti-aliased edges
    offsets = (0.25, 0.75)
    for y in range(size):
        for x in range(size):
            ar = ag = ab = aa = 0.0
            for oy in offsets:
                for ox in offsets:
                    sr, sg, sb, sa = sample_pixel(x + ox, y + oy, float(size))
                    ar += sr * sa
                    ag += sg * sa
                    ab += sb * sa
                    aa += sa
            aa /= 4.0
            idx = (y * size + x) * 4
            if aa > 1e-5:
                buf[idx] = int(max(0, min(255, round(ar / (4.0 * aa)))))
                buf[idx + 1] = int(max(0, min(255, round(ag / (4.0 * aa)))))
                buf[idx + 2] = int(max(0, min(255, round(ab / (4.0 * aa)))))
                buf[idx + 3] = int(max(0, min(255, round(aa * 255.0))))
    write_png_rgba(out_path, size, size, bytes(buf))


def write_svg(out_path: str) -> None:
    svg = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#141C29"/>
      <stop offset="100%" stop-color="#0A0F17"/>
    </linearGradient>
    <radialGradient id="glow" cx="50%" cy="35%" r="48%">
      <stop offset="0%" stop-color="#38BDF8" stop-opacity="0.28"/>
      <stop offset="100%" stop-color="#38BDF8" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect x="15" y="15" width="226" height="226" rx="56" fill="url(#bg)" stroke="#38BDF8" stroke-opacity="0.45" stroke-width="3"/>
  <rect x="15" y="15" width="226" height="226" rx="56" fill="url(#glow)"/>
  <g fill="none" stroke="#38BDF8" stroke-linecap="round" stroke-width="9.2">
    <path d="M 100.5 117.7 A 35.8 35.8 0 0 1 155.5 117.7" stroke-opacity="1.0"/>
    <path d="M 80.9 101.3 A 61.4 61.4 0 0 1 175.1 101.3" stroke-opacity="0.86"/>
    <path d="M 61.3 84.9 A 87.0 87.0 0 0 1 194.7 84.9" stroke-opacity="0.72"/>
  </g>
  <rect x="59" y="148" width="138" height="51" rx="11" fill="#222C3B" stroke="#F0F6FC" stroke-opacity="0.82" stroke-width="4.5"/>
  <circle cx="78" cy="173.5" r="5.8" fill="#3FB950"/>
  <rect x="130" y="170.5" width="46" height="6" rx="3" fill="#8B949E" fill-opacity="0.5"/>
</svg>
"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(svg)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <assets_dir>", file=sys.stderr)
        return 2
    assets_dir = sys.argv[1]
    os.makedirs(assets_dir, exist_ok=True)
    png_path = os.path.join(assets_dir, "wireless-block-bridge.png")
    svg_path = os.path.join(assets_dir, "wireless-block-bridge.svg")
    render_png_256(png_path)
    write_svg(svg_path)
    print(f"Generated {png_path} and {svg_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
