"""Generate minimalist Spotify-themed icon assets (icon.ico and icon.png)."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw


BG_COLOR = (18, 18, 18, 255)        # #121212
CARD_COLOR = (28, 28, 28, 255)      # #1C1C1C
GREEN_COLOR = (29, 185, 84, 255)    # #1DB954
GREEN_BRIGHT = (30, 215, 96, 255)   # #1ED760


def draw_icon(size: int = 512) -> Image.Image:
    """Draw a crisp vector-like icon at high resolution using supersampling."""
    scale = 4
    canvas_size = size * scale
    img = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Outer rounded square background (#121212) with subtle green border accent
    margin = int(canvas_size * 0.04)
    radius = int(canvas_size * 0.22)
    draw.rounded_rectangle(
        [margin, margin, canvas_size - margin, canvas_size - margin],
        radius=radius,
        fill=BG_COLOR,
        outline=(40, 40, 40, 255),
        width=max(2, int(canvas_size * 0.015)),
    )

    # Central Spotify green circle (#1DB954)
    cx, cy = canvas_size // 2, canvas_size // 2
    circle_r = int(canvas_size * 0.34)
    draw.ellipse(
        [cx - circle_r, cy - circle_r, cx + circle_r, cy + circle_r],
        fill=GREEN_COLOR,
    )

    # Three stylized curved signal/sound wave bars inside the circle (in #121212)
    # Drawn as thick rounded arcs using angled chords/polylines with round caps
    waves = [
        # (y_offset_ratio, half_width_ratio, arch_height_ratio, thickness_ratio)
        (-0.10, 0.21, 0.065, 0.052),
        (0.01, 0.175, 0.052, 0.046),
        (0.115, 0.135, 0.038, 0.040),
    ]
    import math

    for y_off, hw, ah, th in waves:
        steps = 256
        base_y = cy + y_off * canvas_size
        span = hw * canvas_size
        arch = ah * canvas_size
        stroke = max(2, int(th * canvas_size))
        r_cap = stroke / 2.0
        tilt = -0.06 * canvas_size  # subtle Spotify-style upward-right tilt

        for i in range(steps + 1):
            t = -1.0 + 2.0 * (i / steps)
            x = cx + t * span
            y = base_y - arch * math.cos(t * math.pi * 0.5) + tilt * (t * 0.5)
            draw.ellipse([x - r_cap, y - r_cap, x + r_cap, y + r_cap], fill=BG_COLOR)

    # Small network/RPC link badge in bottom-right corner
    badge_r = int(canvas_size * 0.125)
    bx = int(canvas_size * 0.78)
    by = int(canvas_size * 0.78)
    draw.ellipse(
        [bx - badge_r - int(canvas_size * 0.025), by - badge_r - int(canvas_size * 0.025),
         bx + badge_r + int(canvas_size * 0.025), by + badge_r + int(canvas_size * 0.025)],
        fill=BG_COLOR,
    )
    draw.ellipse(
        [bx - badge_r, by - badge_r, bx + badge_r, by + badge_r],
        fill=GREEN_BRIGHT,
    )
    # Checkmark inside badge
    chk_w = max(2, int(canvas_size * 0.028))
    p1 = (bx - int(badge_r * 0.42), by + int(badge_r * 0.02))
    p2 = (bx - int(badge_r * 0.08), by + int(badge_r * 0.36))
    p3 = (bx + int(badge_r * 0.45), by - int(badge_r * 0.32))
    draw.line([p1, p2, p3], fill=BG_COLOR, width=chk_w, joint="curve")
    for px, py in (p1, p2, p3):
        rc = chk_w / 2.0
        draw.ellipse([px - rc, py - rc, px + rc, py + rc], fill=BG_COLOR)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    assets_dir = root / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    base = draw_icon(512)
    png_path = assets_dir / "icon.png"
    ico_path = assets_dir / "icon.ico"

    base.resize((256, 256), Image.Resampling.LANCZOS).save(png_path, format="PNG")
    base.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(f"Generated {png_path} and {ico_path}")


if __name__ == "__main__":
    main()
