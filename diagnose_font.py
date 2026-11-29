# -*- coding: utf-8 -*-
"""遍历界面所有 tk 原生控件，算前景/背景对比度，列出读不清的项。"""
import tkinter as tk
import E6CertChainForge as g


def lum(hexcolor):
    h = hexcolor.lstrip("#")
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    r, gg, b = (int(h[i:i + 2], 16) / 255.0 for i in (0, 2, 4))

    def f(c):
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    return 0.2126 * f(r) + 0.7152 * f(gg) + 0.0722 * f(b)


def ratio(fg, bg):
    a, b = lum(fg), lum(bg)
    if a < b:
        a, b = b, a
    return (a + 0.05) / (b + 0.05)


app = g.App()
app.update()
rows = []


def walk(w):
    for ch in w.winfo_children():
        cls = ch.winfo_class()
        if cls in ("Label", "Button", "Text", "Frame", "Menu", "Listbox", "Entry"):
            try:
                fg = str(ch.cget("fg"))
                bg = str(ch.cget("bg"))
                txt = ""
                if cls in ("Label", "Button"):
                    txt = str(ch.cget("text"))[:46]
                r = ratio(fg, bg) if fg.startswith("#") and bg.startswith("#") else None
                if r is not None and r < 3.2:
                    rows.append((cls, round(r, 2), fg, bg, txt))
            except Exception:
                pass
        walk(ch)


for i in range(len(app.nb.tabs())):
    app.nb.select(i)
    app.update()
walk(app)

rows.sort(key=lambda x: x[1])
print("低对比控件 %d 个：" % len(rows))
for r in rows:
    print("  %-6s %.2f fg=%s bg=%s  %s" % r)
app.destroy()
