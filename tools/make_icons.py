"""Regenerate extension icons from the CromboPixel SVG.

Dev-only helper. The extension itself has no build step; the generated PNGs are
committed and used directly by manifest.json. Requires Pillow and CairoSVG:

    python -m pip install pillow cairosvg
    python tools/make_icons.py
"""

import io
from pathlib import Path

import cairosvg
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "CromboPixel.svg"
OUTPUT_DIR = ROOT / "icons"
SIZES = (16, 48, 128)
RASTER_SIZE = 1024


def main():
    svg = SOURCE.read_bytes()
    png = cairosvg.svg2png(bytestring=svg, output_width=RASTER_SIZE, output_height=RASTER_SIZE)
    art = Image.open(io.BytesIO(png)).convert("RGBA")

    alpha = art.getchannel("A")
    bounds = alpha.getbbox()
    if bounds is None:
        raise SystemExit("SVG has no visible pixels")

    art = art.crop(bounds)
    side = max(art.size)
    padding = max(2, round(side * 0.04))
    canvas_size = side + padding * 2
    canvas = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    canvas.paste(art, ((canvas_size - art.width) // 2, (canvas_size - art.height) // 2))

    OUTPUT_DIR.mkdir(exist_ok=True)
    for size in SIZES:
        icon = canvas.resize((size, size), Image.Resampling.LANCZOS)
        path = OUTPUT_DIR / f"icon-{size}.png"
        icon.save(path, "PNG", optimize=True)
        print(f"{path.name}: {path.stat().st_size} bytes")


if __name__ == "__main__":
    main()
