# -*- coding: utf-8 -*-
"""把生成的图标 PNG 转成多尺寸 .ico（含 16/24/32/48/64/128/256）。"""
import sys
from PIL import Image, ImageDraw

src = sys.argv[1] if len(sys.argv) > 1 else "icon_src.png"
out = sys.argv[2] if len(sys.argv) > 2 else "app.ico"

im = Image.open(src).convert("RGBA")
print("src size", im.size, "has_alpha", im.getchannel("A").getextrema())

# 1) 找到图形实际边界（透明通道优先，否则用与白底的差异）
if im.getchannel("A").getextrema()[0] < 250:
    bbox = im.getchannel("A").getbbox()
else:
    px = im.load()
    w, h = im.size
    x0, y0, x1, y1 = w, h, 0, 0
    for y in range(0, h, 2):
        for x in range(0, w, 2):
            r, g, b, a = px[x, y]
            if not (r > 245 and g > 245 and b > 245):
                x0 = min(x0, x); y0 = min(y0, y)
                x1 = max(x1, x); y1 = max(y1, y)
    bbox = (x0, y0, x1 + 1, y1 + 1)
print("bbox", bbox)

im = im.crop(bbox)
side = max(im.size)
canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
canvas.paste(im, ((side - im.width) // 2, (side - im.height) // 2))

# 2) 圆角蒙版（22% 半径），保证四角透明
r = int(side * 0.22)
mask = Image.new("L", (side, side), 0)
d = ImageDraw.Draw(mask)
d.rounded_rectangle([0, 0, side - 1, side - 1], radius=r, fill=255)
canvas.putalpha(mask)
canvas.save("icon_1024.png")

# 3) 多尺寸 ico
sizes = [(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)]
canvas.resize((256, 256), Image.LANCZOS).save(out, format="ICO", sizes=sizes)
print("ico ok", out)

# 4) 供 tkinter 使用的 64px PNG base64
canvas.resize((64, 64), Image.LANCZOS).save("icon_64.png")
print("png ok icon_64.png")
