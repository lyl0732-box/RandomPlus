# -*- coding: utf-8 -*-
"""
随机Plus 图标生成脚本
用 Pillow 程序化绘制：渐变圆角底板 + 倾斜骰子 + 右上角 “+” 徽标，
输出多尺寸 icon.ico（16~256 px）与预览用 icon.png。

用法：python make_icon.py
"""
import os
from PIL import Image, ImageDraw, ImageFilter, ImageChops

S = 1024                      # 母版分辨率，最后下采样，保证小尺寸边缘平滑
HERE = os.path.dirname(os.path.abspath(__file__))


def hex_rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def diagonal_gradient(size, c1, c2, c3):
    """左上 -> 右下 三色对角渐变"""
    g = Image.linear_gradient("L").resize((size * 2, size * 2)).rotate(
        -45, resample=Image.BICUBIC).crop((size // 2, size // 2, size // 2 + size, size // 2 + size))
    a = Image.new("RGB", (size, size), c1)
    b = Image.new("RGB", (size, size), c2)
    c = Image.new("RGB", (size, size), c3)
    # 前半段 c1->c2，后半段 c2->c3
    m1 = g.point(lambda v: min(255, v * 2))
    m2 = g.point(lambda v: max(0, v * 2 - 255))
    ab = Image.composite(b, a, m1)
    return Image.composite(c, ab, m2)


def rounded_mask(size, box, radius):
    m = Image.new("L", (size, size), 0)
    ImageDraw.Draw(m).rounded_rectangle(box, radius=radius, fill=255)
    return m


def build_master():
    canvas = Image.new("RGBA", (S, S), (0, 0, 0, 0))

    # 1) 渐变圆角底板
    pad = 40
    bg = diagonal_gradient(S, hex_rgb("#5b2bd9"), hex_rgb("#3a5cf5"), hex_rgb("#16c6e6")).convert("RGBA")
    base_mask = rounded_mask(S, (pad, pad, S - pad, S - pad), 220)

    # 底板上叠一层柔光（左上高光）
    glow = Image.new("L", (S, S), 0)
    ImageDraw.Draw(glow).ellipse((-200, -260, 700, 560), fill=120)
    glow = glow.filter(ImageFilter.GaussianBlur(120))
    white = Image.new("RGBA", (S, S), (255, 255, 255, 255))
    bg = Image.composite(white, bg, glow)

    # 细微的“噪声点阵”装饰：右下方的小圆点网格，暗示随机/熵
    deco = ImageDraw.Draw(bg)
    for i in range(9):
        for j in range(9):
            x, y = 560 + i * 44, 560 + j * 44
            if (i * 7 + j * 3) % 5 in (0, 2):
                r = 6
                deco.ellipse((x - r, y - r, x + r, y + r), fill=(255, 255, 255, 70))

    canvas.paste(bg, (0, 0), base_mask)

    # 2) 骰子（白色圆角方块，倾斜），先画在独立图层上再旋转
    die_size = 520
    layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    x0 = (S - die_size) // 2 - 30
    y0 = (S - die_size) // 2 + 40
    box = (x0, y0, x0 + die_size, y0 + die_size)
    d.rounded_rectangle(box, radius=110, fill=(255, 255, 255, 255))
    # 底部轻微阴影带，增加立体感
    shade = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(shade).rectangle(
        (x0, y0 + die_size * 0.70, x0 + die_size, y0 + die_size), fill=(70, 80, 160, 30))
    layer = Image.alpha_composite(layer, Image.composite(
        shade, Image.new("RGBA", (S, S), (0, 0, 0, 0)), rounded_mask(S, box, 110)))
    d = ImageDraw.Draw(layer)

    # 五点骰面，点用深靛蓝；中心点用强调色
    pip_r = 50
    cx, cy = x0 + die_size / 2, y0 + die_size / 2
    off = die_size * 0.27
    pips = [(cx - off, cy - off), (cx + off, cy - off), (cx - off, cy + off), (cx + off, cy + off)]
    for (px, py) in pips:
        d.ellipse((px - pip_r, py - pip_r, px + pip_r, py + pip_r), fill=hex_rgb("#1c2160") + (255,))
    d.ellipse((cx - pip_r - 6, cy - pip_r - 6, cx + pip_r + 6, cy + pip_r + 6), fill=hex_rgb("#ff4f8b") + (255,))

    layer = layer.rotate(12, resample=Image.BICUBIC, center=(cx, cy))

    # 骰子投影
    alpha = layer.getchannel("A")
    shadow = Image.new("RGBA", (S, S), (10, 10, 50, 0))
    shadow.putalpha(ImageChops.offset(alpha, 18, 34).point(lambda v: int(v * 0.45)))
    shadow = shadow.filter(ImageFilter.GaussianBlur(28))
    canvas = Image.alpha_composite(canvas, shadow)
    canvas = Image.alpha_composite(canvas, layer)

    # 3) 右上角 “+” 徽标（暖色渐变圆）
    bx, by, br = 770, 250, 150
    badge_bg = diagonal_gradient(S, hex_rgb("#ffb347"), hex_rgb("#ff6a6a"), hex_rgb("#ff3d8b")).convert("RGBA")
    bmask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(bmask).ellipse((bx - br, by - br, bx + br, by + br), fill=255)
    # 徽标外圈描边（白色）
    ring = Image.new("L", (S, S), 0)
    ImageDraw.Draw(ring).ellipse((bx - br - 18, by - br - 18, bx + br + 18, by + br + 18), fill=255)
    ring_shadow = Image.new("RGBA", (S, S), (10, 10, 50, 0))
    ring_shadow.putalpha(ImageChops.offset(ring, 10, 18).point(lambda v: int(v * 0.35)))
    canvas = Image.alpha_composite(canvas, ring_shadow.filter(ImageFilter.GaussianBlur(18)))
    canvas.paste((255, 255, 255, 255), (0, 0), ring)
    canvas.paste(badge_bg, (0, 0), bmask)
    d = ImageDraw.Draw(canvas)
    arm, th = 82, 34
    d.rounded_rectangle((bx - arm, by - th // 2, bx + arm, by + th // 2), radius=th // 2, fill=(255, 255, 255, 255))
    d.rounded_rectangle((bx - th // 2, by - arm, bx + th // 2, by + arm), radius=th // 2, fill=(255, 255, 255, 255))

    # 裁掉底板外的投影溢出
    outer = rounded_mask(S, (0, 0, S, S), 240)
    canvas.putalpha(ImageChops.multiply(canvas.getchannel("A"), outer))
    return canvas


def main():
    master = build_master()
    sizes = [256, 128, 64, 48, 32, 24, 16]
    imgs = [master.resize((s, s), Image.LANCZOS) for s in sizes]
    ico_path = os.path.join(HERE, "icon.ico")
    imgs[0].save(ico_path, format="ICO", sizes=[(s, s) for s in sizes], append_images=imgs[1:])
    master.resize((512, 512), Image.LANCZOS).save(os.path.join(HERE, "icon.png"))
    print("已生成:", ico_path)


if __name__ == "__main__":
    main()
