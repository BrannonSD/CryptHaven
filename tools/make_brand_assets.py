"""Regenerate every raster copy of the CryptHaven brand mark from one drawing.

Outputs: app_icon.ico (EXE + launcher), web/assets/icon-180.png and
icon-512.png (home-screen / manifest), docs/brand/mark-256.png and
docs/brand/banner.png (README). The vector favicon lives in
web/assets/favicon.svg and uses the same geometry.

    python tools/make_brand_assets.py [--banner-only]

The banner uses Segoe UI from the Windows Fonts folder when present.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from crypthaven_server import draw_brand_mark  # noqa: E402


def _font(names, size):
    from PIL import ImageFont
    for name in names:
        path = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", name)
        if os.path.isfile(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default(size=size)


def make_banner(path, scale=2):
    """README header: mark, wordmark, one-line promise and the security pills."""
    from PIL import Image, ImageDraw, ImageFilter
    w, h = 1280 * scale, 300 * scale
    top, bottom = (9, 13, 24), (14, 22, 42)
    banner = Image.new("RGB", (w, h))
    px = ImageDraw.Draw(banner)
    for y in range(h):
        k = y / (h - 1)
        px.line([(0, y), (w, y)], fill=tuple(round(a + (b - a) * k) for a, b in zip(top, bottom)))
    glow = Image.new("L", (w, h), 0)
    ImageDraw.Draw(glow).ellipse((70 * scale, 40 * scale, 280 * scale, 260 * scale), fill=150)
    glow = glow.filter(ImageFilter.GaussianBlur(60 * scale))
    banner.paste(Image.new("RGB", (w, h), (56, 140, 248)), (0, 0), glow)
    mark = draw_brand_mark(176 * scale)
    banner.paste(mark, (84 * scale, (h - mark.height) // 2), mark)
    d = ImageDraw.Draw(banner)
    x = 300 * scale
    d.text((x, 62 * scale), "CryptHaven", font=_font(["segoeuib.ttf"], 84 * scale), fill=(255, 255, 255))
    d.text((x + 3 * scale, 168 * scale), "Your private photo & video gallery. Decrypted only on your device.",
           font=_font(["segoeui.ttf"], 27 * scale), fill=(176, 190, 214))
    pill_font = _font(["seguisb.ttf", "segoeuib.ttf"], 18 * scale)
    px0 = x + 3 * scale
    for label in ("Zero-knowledge", "AES-256-GCM", "Argon2id", "Post-quantum TLS", "Live Photos"):
        tw = d.textlength(label, font=pill_font)
        box = (px0, 216 * scale, px0 + tw + 28 * scale, 250 * scale)
        d.rounded_rectangle(box, radius=17 * scale, fill=(24, 36, 62), outline=(52, 78, 120), width=scale)
        d.text((px0 + 14 * scale, 220 * scale), label, font=pill_font, fill=(214, 226, 246))
        px0 = box[2] + 10 * scale
    banner.resize((w // scale, h // scale), Image.LANCZOS).save(path, optimize=True)


def main():
    os.makedirs(os.path.join(ROOT, "docs", "brand"), exist_ok=True)
    make_banner(os.path.join(ROOT, "docs", "brand", "banner.png"))
    if "--banner-only" in sys.argv:
        print("banner written")
        return
    os.makedirs(os.path.join(ROOT, "web", "assets"), exist_ok=True)
    os.makedirs(os.path.join(ROOT, "docs", "brand"), exist_ok=True)
    for size, name in ((180, "icon-180.png"), (512, "icon-512.png")):
        draw_brand_mark(size).save(os.path.join(ROOT, "web", "assets", name), optimize=True)
    draw_brand_mark(256).save(os.path.join(ROOT, "docs", "brand", "mark-256.png"), optimize=True)
    sizes = [(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48), (64, 64), (128, 128), (256, 256)]
    icons = {s: draw_brand_mark(s[0]) for s in sizes}
    icons[(256, 256)].save(os.path.join(ROOT, "app_icon.ico"), sizes=sizes,
                           append_images=[icons[s] for s in sizes[:-1]])
    print("brand assets written")


if __name__ == "__main__":
    main()
