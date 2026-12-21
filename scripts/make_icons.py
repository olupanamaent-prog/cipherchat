"""Generate Cipher app icons for the web app, Android wrapper, and desktop app."""
from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
SIZE = 1024
BG = (11, 20, 26, 255)
GREEN_TOP = (6, 207, 156)
GREEN_BOTTOM = (0, 128, 101)
DARK = (4, 18, 14, 255)
KEY = (6, 207, 156, 255)


def shield_points(scale=1.0, cy=0.0):
    # Shield centered at (512, 512), scaled around the center.
    raw = []

    def add(points):
        raw.extend(points)

    def quad(p0, p1, p2, steps=28):
        for i in range(1, steps + 1):
            t = i / steps
            x = (1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t ** 2 * p2[0]
            y = (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t ** 2 * p2[1]
            raw.append((x, y))

    raw.append((512, 128))
    quad((512, 128), (670, 190), (790, 242))
    quad((790, 242), (800, 270), (798, 310))
    raw.append((798, 478))
    quad((798, 478), (790, 650), (512, 878))
    quad((512, 878), (234, 650), (226, 478))
    raw.append((226, 478))
    quad((226, 478), (224, 270), (234, 242), 4)
    quad((234, 242), (354, 190), (512, 128))
    out = []
    for x, y in raw:
        out.append((512 + (x - 512) * scale, 512 + (y - 512) * scale + cy))
    return out


def gradient(size, top, bottom):
    img = Image.new("RGB", (1, size))
    px = img.load()
    for y in range(size):
        t = y / max(1, size - 1)
        px[0, y] = tuple(round(top[i] + (bottom[i] - top[i]) * t) for i in range(3))
    return img.resize((size, size))


def draw_icon(rounded=True, maskable=False):
    scale = 0.78 if maskable else 0.94
    icon = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    draw = ImageDraw.Draw(icon)
    if rounded:
        draw.rounded_rectangle((0, 0, SIZE, SIZE), radius=220, fill=BG)
    else:
        draw.rectangle((0, 0, SIZE, SIZE), fill=BG)

    # Soft inner glow behind the shield.
    glow = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse((160, 130, 864, 834), fill=(6, 207, 156, 34))
    icon = Image.alpha_composite(icon, glow)
    draw = ImageDraw.Draw(icon)

    points = shield_points(scale)
    mask = Image.new("L", (SIZE, SIZE), 0)
    ImageDraw.Draw(mask).polygon(points, fill=255)
    shield = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    shield.paste(gradient(SIZE, GREEN_TOP, GREEN_BOTTOM), (0, 0))
    icon.paste(shield, (0, 0), mask)
    draw = ImageDraw.Draw(icon)

    def s(v):
        return 512 + (v - 512) * scale

    # Padlock body and shackle.
    body = (s(386), s(492), s(638), s(690))
    draw.rounded_rectangle(body, radius=int(46 * scale), fill=DARK)
    shackle_w = int(48 * scale)
    draw.rounded_rectangle((s(432), s(352), s(592), s(580)), radius=int(80 * scale), outline=DARK, width=shackle_w)
    # Cover the lower part of the shackle so it looks like an arch.
    draw.rounded_rectangle((s(386), s(492), s(638), s(690)), radius=int(46 * scale), fill=DARK)
    # Keyhole.
    kx, ky = s(512), s(566)
    kr = 29 * scale
    draw.ellipse((kx - kr, ky - kr, kx + kr, ky + kr), fill=KEY)
    draw.polygon([(kx - 10 * scale, ky + 12 * scale), (kx + 10 * scale, ky + 12 * scale), (kx + 16 * scale, ky + 72 * scale), (kx - 16 * scale, ky + 72 * scale)], fill=KEY)
    return icon


def save(icon, path, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    icon.resize((size, size), Image.LANCZOS).save(path, optimize=True)
    print(f"wrote {path.relative_to(ROOT)}")


public_icons = ROOT / "public" / "icons"
standard = draw_icon(rounded=True, maskable=False)
maskable = draw_icon(rounded=False, maskable=True)
opaque = draw_icon(rounded=False, maskable=False)

save(standard, public_icons / "icon-192.png", 192)
save(standard, public_icons / "icon-512.png", 512)
save(maskable, public_icons / "icon-maskable-512.png", 512)
save(opaque, public_icons / "apple-touch-icon.png", 180)

save(standard, ROOT / "mobile" / "android" / "res" / "drawable" / "ic_launcher.png", 192)

desktop_build = ROOT / "desktop" / "build"
desktop_build.mkdir(parents=True, exist_ok=True)
ico = standard.resize((256, 256), Image.LANCZOS)
ico.save(desktop_build / "icon.ico", format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print(f"wrote {(desktop_build / 'icon.ico').relative_to(ROOT)}")
