# -*- coding: utf-8 -*-
"""直接起 App 选页签后截图（避免 EXE 环境下 E6_TAB 未生效的问题）。"""
import ctypes, ctypes.wintypes as w, sys, time
from ctypes import wintypes

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    pass
import E6CertChainForge as G

tab = int(sys.argv[1])
out = sys.argv[2] if len(sys.argv) > 2 else "shot_app_%d.png" % tab
mpkg = sys.argv[3] if len(sys.argv) > 3 else None

app = G.App()
app.nb.select(tab)
if mpkg:
    app.var_input.set(mpkg)
for _ in range(60):
    app.update()
    time.sleep(0.02)
time.sleep(0.4)

u32 = ctypes.windll.user32
g32 = ctypes.windll.gdi32
hwnd = app.winfo_id()
for _ in range(6):
    p = u32.GetParent(hwnd)
    if not p:
        break
    hwnd = p

r = wintypes.RECT()
u32.GetWindowRect(hwnd, ctypes.byref(r))
W, H = r.right - r.left, r.bottom - r.top
hdc = u32.GetWindowDC(hwnd)
mdc = g32.CreateCompatibleDC(hdc)
bmp = g32.CreateCompatibleBitmap(hdc, W, H)
g32.SelectObject(mdc, bmp)
u32.PrintWindow(hwnd, mdc, 2)


class BIH(ctypes.Structure):
    _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG), ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD)]

bi = BIH(ctypes.sizeof(BIH), W, -H, 1, 32, 0, 0, 0, 0, 0, 0)
buf = ctypes.create_string_buffer(W * H * 4)
g32.GetDIBits(mdc, bmp, 0, H, buf, ctypes.byref(bi), 0)
g32.DeleteObject(bmp)
g32.DeleteDC(mdc)
u32.ReleaseDC(hwnd, hdc)
from PIL import Image
img = Image.frombuffer("RGBA", (W, H), buf.raw, "raw", "BGRA", 0, 1).convert("RGB")
if W > 1240:
    img = img.resize((1240, int(H * 1240 / W)))
img.save(out)
print("tab", tab, "->", out, (W, H))
app.destroy()
