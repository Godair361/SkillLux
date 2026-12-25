#!/usr/bin/env python3
"""Generate crisp, exact-geometry SkillLux brand logo assets (SVG + 1024x1024 PNGs)
matching the official SVG mark in prototype/index.html.
Uses 4x supersampling (4096x4096 -> 1024x1024 LANCZOS) for razor-sharp anti-aliasing.
"""
from __future__ import annotations

import math
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter

OUT_DIR = Path(__file__).resolve().parent
SIZE = 1024
SS = 4  # 4x supersampling
S = SIZE * SS  # 4096


def draw_prism_mark(
    draw: ImageDraw.ImageDraw,
    cx: float,
    cy: float,
    scale: float,
    stroke_color: tuple[int, int, int, int],
    stroke_w: int,
) -> None:
    """Exact refined SkillLux prism/beam geometry on viewBox 0 0 24 24.
    Uses clean miter-rounded vertices & true mathematical crossbar intersections.
    """
    def pt(vx: float, vy: float) -> tuple[float, float]:
        # Optical center sits slightly above geometric midpoint of the triangle
        return cx + (vx - 12.0) * scale, cy + (vy - 11.8) * scale

    r = stroke_w / 2.0

    def cap_circle(p: tuple[float, float]) -> None:
        draw.ellipse([p[0] - r, p[1] - r, p[0] + r, p[1] + r], fill=stroke_color)

    def seg(p1: tuple[float, float], p2: tuple[float, float], w: int | None = None) -> None:
        sw = stroke_w if w is None else w
        sr = sw / 2.0
        draw.line([p1, p2], fill=stroke_color, width=sw)
        draw.ellipse([p1[0] - sr, p1[1] - sr, p1[0] + sr, p1[1] + sr], fill=stroke_color)
        draw.ellipse([p2[0] - sr, p2[1] - sr, p2[0] + sr, p2[1] + sr], fill=stroke_color)

    p_top = pt(12, 2.8)
    p_apex = pt(12, 7.2)
    p_bl = pt(5.0, 19.2)
    p_br = pt(19.0, 19.2)
    # Exact triangle edge intersection at y = 15.2 -> frac = (15.2-7.2)/(19.2-7.2) = 2/3
    # half-width = 7.0 * (2/3) = 4.667
    p_ml = pt(12.0 - 4.667, 15.2)
    p_mr = pt(12.0 + 4.667, 15.2)

    seg(p_top, p_apex)
    seg(p_apex, p_bl)
    seg(p_apex, p_br)
    seg(p_bl, p_br)
    seg(p_ml, p_mr, w=max(2, int(round(stroke_w * 0.92))))


def build_dark_avatar() -> Image.Image:
    """Matte obsidian Apple-grade studio background + crisp refined white prism mark.
    Safe inside both full-square AND circular avatar crops (GitHub, X, Bilibili, WeChat, Xiaohongshu).
    """
    img = Image.new("RGBA", (S, S), (16, 16, 18, 255))
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([S * 0.05, -S * 0.28, S * 0.95, S * 0.65], fill=(255, 255, 255, 20))
    glow = glow.filter(ImageFilter.GaussianBlur(S * 0.16))
    img.alpha_composite(glow)

    ring = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    rd = ImageDraw.Draw(ring)
    pad_r = S * 0.105
    rd.ellipse([pad_r, pad_r, S - pad_r, S - pad_r], outline=(255, 255, 255, 18), width=int(1.6 * SS))
    img.alpha_composite(ring)

    draw = ImageDraw.Draw(img)
    mark_scale = S * 0.0265
    draw_prism_mark(
        draw,
        cx=S * 0.5,
        cy=S * 0.5,
        scale=mark_scale,
        stroke_color=(250, 250, 249, 255),
        stroke_w=int(round(1.18 * mark_scale)),
    )
    return img.resize((SIZE, SIZE), Image.Resampling.LANCZOS).convert("RGB")


def build_light_avatar() -> Image.Image:
    """Warm paper #FAFAF9 + matte obsidian squircle badge matching SkillLux welcome sheet 1:1."""
    img = Image.new("RGBA", (S, S), (250, 250, 249, 255))

    box_sz = S * 0.60
    half = box_sz / 2.0
    x0, y0 = S / 2 - half, S / 2 - half
    x1, y1 = S / 2 + half, S / 2 + half
    rad = box_sz * 0.225

    sh = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    sd = ImageDraw.Draw(sh)
    sd.rounded_rectangle([x0, y0 + S * 0.020, x1, y1 + S * 0.020], radius=rad, fill=(24, 24, 27, 44))
    sh = sh.filter(ImageFilter.GaussianBlur(S * 0.034))
    img.alpha_composite(sh)

    sh2 = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    sd2 = ImageDraw.Draw(sh2)
    sd2.rounded_rectangle([x0, y0 + S * 0.007, x1, y1 + S * 0.007], radius=rad, fill=(24, 24, 27, 26))
    sh2 = sh2.filter(ImageFilter.GaussianBlur(S * 0.009))
    img.alpha_composite(sh2)

    sq = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    sqd = ImageDraw.Draw(sq)
    sqd.rounded_rectangle([x0, y0, x1, y1], radius=rad, fill=(22, 22, 25, 255))

    # Very subtle soft overhead studio sheen (no harsh curve edge)
    top_hl = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    thd = ImageDraw.Draw(top_hl)
    thd.ellipse([x0 - box_sz * 0.25, y0 - box_sz * 0.55, x1 + box_sz * 0.25, y0 + box_sz * 0.45], fill=(255, 255, 255, 18))
    top_hl = top_hl.filter(ImageFilter.GaussianBlur(S * 0.07))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([x0, y0, x1, y1], radius=rad, fill=255)
    sq.paste(Image.alpha_composite(sq, top_hl), (0, 0), mask)

    sqd = ImageDraw.Draw(sq)
    sqd.rounded_rectangle([x0 + SS, y0 + SS, x1 - SS, y1 - SS], radius=rad - SS, outline=(72, 72, 78, 150), width=int(1.6 * SS))
    img.alpha_composite(sq)

    draw = ImageDraw.Draw(img)
    mark_scale = S * 0.0205
    draw_prism_mark(
        draw,
        cx=S * 0.5,
        cy=S * 0.5,
        scale=mark_scale,
        stroke_color=(250, 250, 249, 255),
        stroke_w=int(round(1.24 * mark_scale)),
    )
    return img.resize((SIZE, SIZE), Image.Resampling.LANCZOS).convert("RGB")


def write_svg() -> Path:
    svg = """<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512" fill="none">
  <rect width="512" height="512" rx="115" fill="#161619"/>
  <rect x="2" y="2" width="508" height="508" rx="113" stroke="#3F3F46" stroke-width="2" stroke-opacity="0.45"/>
  <g transform="translate(256, 260) scale(15.2) translate(-12, -11.8)" stroke="#FAFAF9" stroke-width="1.22" stroke-linecap="round" stroke-linejoin="round">
    <line x1="12" y1="2.8" x2="12" y2="7.2"/>
    <path d="M12 7.2L5 19.2h14L12 7.2z"/>
    <line x1="7.333" y1="15.2" x2="16.667" y2="15.2"/>
  </g>
</svg>
"""
    p = OUT_DIR / "skilllux-logo.svg"
    p.write_text(svg, encoding="utf-8")
    return p


def main() -> None:
    dark_p = OUT_DIR / "skilllux-avatar-dark.png"
    light_p = OUT_DIR / "skilllux-avatar-light.png"
    dark_img = build_dark_avatar()
    dark_img.save(dark_p, optimize=True)
    light_img = build_light_avatar()
    light_img.save(light_p, optimize=True)
    svg_p = write_svg()

    # Also save a tiny circular crop check preview (will delete after visual review)
    prev = Image.new("RGB", (1024, 512), (235, 235, 238))
    cmask = Image.new("L", (440, 440), 0)
    ImageDraw.Draw(cmask).ellipse([0, 0, 439, 439], fill=255)
    prev.paste(dark_img.resize((440, 440), Image.Resampling.LANCZOS), (44, 36), cmask)
    prev.paste(light_img.resize((440, 440), Image.Resampling.LANCZOS), (540, 36), cmask)
    prev.save(OUT_DIR / "_circle_preview.png")

    print(f"[+] Generated {dark_p.name} ({dark_p.stat().st_size / 1024:.1f} KB)")
    print(f"[+] Generated {light_p.name} ({light_p.stat().st_size / 1024:.1f} KB)")
    print(f"[+] Generated {svg_p.name} ({svg_p.stat().st_size} B)")


if __name__ == "__main__":
    main()
