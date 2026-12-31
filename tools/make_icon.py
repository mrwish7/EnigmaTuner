"""Draw the EnigmaTuner icon (a satellite dish) and write assets/icon.ico (+ a PNG preview).

    python tools/make_icon.py
Needs Pillow. Drawn at 1024 px and downsampled for each icon size.
"""
import math
import os

from PIL import Image, ImageDraw

S = 1024
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "assets")

BG_TOP, BG_BOT = (38, 52, 74), (16, 21, 31)
RIM = (140, 185, 255)
FACE, FACE_IN = (236, 241, 248), (196, 210, 228)
SHELL = (120, 136, 160)
METAL = (170, 182, 200)
WAVE = (140, 185, 255)
LNB = (240, 200, 80)


def background():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    grad = Image.new("RGBA", (S, S))
    gd = ImageDraw.Draw(grad)
    for y in range(S):
        t = y / (S - 1)
        gd.line([(0, y), (S, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(BG_TOP, BG_BOT)) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([24, 24, S - 24, S - 24], radius=210, fill=255)
    img.paste(grad, (0, 0), mask)
    ImageDraw.Draw(img).rounded_rectangle([24, 24, S - 24, S - 24], radius=210, outline=RIM + (90,), width=10)
    return img


def dish_layer(angle_deg):
    """Dish drawn facing up around the layer centre, then rotated so it faces up-right."""
    L = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(L)
    cx, cy = S / 2, S / 2
    # back shell (shows as a crescent under the face)
    d.ellipse([cx - 300, cy - 150, cx + 300, cy + 175], fill=SHELL + (255,))
    # dish face with a slightly darker inner bowl
    d.ellipse([cx - 290, cy - 170, cx + 290, cy + 120], fill=FACE + (255,))
    d.ellipse([cx - 220, cy - 125, cx + 220, cy + 85], fill=FACE_IN + (255,))
    # feed arm and LNB
    d.line([(cx, cy - 25), (cx, cy - 330)], fill=METAL + (255,), width=26)
    d.line([(cx - 200, cy - 60), (cx - 8, cy - 320)], fill=METAL + (255,), width=12)
    d.line([(cx + 200, cy - 60), (cx + 8, cy - 320)], fill=METAL + (255,), width=12)
    d.rounded_rectangle([cx - 42, cy - 400, cx + 42, cy - 310], radius=18, fill=LNB + (255,))
    return L.rotate(angle_deg, resample=Image.BICUBIC, center=(cx, cy))


def rot(p, c, deg):
    a = math.radians(-deg)  # PIL rotates counter-clockwise for positive angles (y down)
    x, y = p[0] - c[0], p[1] - c[1]
    return (c[0] + x * math.cos(a) - y * math.sin(a), c[1] + x * math.sin(a) + y * math.cos(a))


def draw():
    img = background()
    d = ImageDraw.Draw(img)
    angle = -38  # clockwise: face up-right
    off = (-60, 40)  # dish centre relative to the canvas centre
    # stand and base (behind the dish)
    hub = (S / 2 + off[0] + 40, S / 2 + off[1] + 150)
    d.line([hub, (S / 2 - 10, 820)], fill=METAL + (255,), width=44)
    d.polygon([(S / 2 - 170, 860), (S / 2 + 150, 860), (S / 2 + 100, 800), (S / 2 - 120, 800)], fill=SHELL + (255,))
    d.rounded_rectangle([S / 2 - 200, 850, S / 2 + 180, 885], radius=14, fill=METAL + (255,))
    layer = dish_layer(angle)
    img.alpha_composite(layer, (off[0], off[1]))
    # signal waves from the LNB towards the satellite (upper right)
    lnb = rot((S / 2, S / 2 - 355), (S / 2, S / 2), angle)
    lnb = (lnb[0] + off[0], lnb[1] + off[1])
    for i, r in enumerate((80, 140, 200)):
        w = 30 - i * 3
        a = 255 - i * 55
        d.arc([lnb[0] - r, lnb[1] - r, lnb[0] + r, lnb[1] + r], start=-85, end=-5, fill=WAVE + (a,), width=w)
    return img


def main():
    os.makedirs(OUT, exist_ok=True)
    big = draw()
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    imgs = [big.resize((s, s), Image.LANCZOS) for s in sizes]
    imgs[-1].save(os.path.join(OUT, "icon.ico"), sizes=[(s, s) for s in sizes], append_images=imgs[:-1])
    big.resize((256, 256), Image.LANCZOS).save(os.path.join(OUT, "icon.png"))
    print("wrote", os.path.normpath(os.path.join(OUT, "icon.ico")))


if __name__ == "__main__":
    main()
