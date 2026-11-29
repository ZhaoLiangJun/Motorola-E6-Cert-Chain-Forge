# -*- coding: utf-8 -*-
"""按指定缩放启动源码版并截图（验证 125% / 150% 下的排版）。用法：python shot_dpi.py 1.25 0"""
import ctypes, ctypes.wintypes as w, os, subprocess, sys, time
from ctypes import wintypes

u32 = ctypes.windll.user32
g32 = ctypes.windll.gdi32
EnumProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
found = []

def cb(hwnd, lp):
    if not u32.IsWindowVisible(hwnd):
        return True
    n = u32.GetWindowTextLengthW(hwnd)
    if n <= 0:
        return True
    buf = ctypes.create_unicode_buffer(n + 1)
    u32.GetWindowTextW(hwnd, buf, n + 1)
    if "E6CertChainForge" in buf.value and "证书链" in buf.value:
        found.append((hwnd, buf.value))
    return True

def grab(hwnd, out):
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
    g32.DeleteObject(bmp); g32.DeleteDC(mdc); u32.ReleaseDC(hwnd, hdc)
    from PIL import Image
    img = Image.frombuffer("RGBA", (W, H), buf.raw, "raw", "BGRA", 0, 1)
    img.convert("RGB").save(out)
    return W, H

scale = sys.argv[1]
tab = sys.argv[2] if len(sys.argv) > 2 else "0"
env = dict(os.environ)
env["E6_DPI_SCALE"] = scale
env["E6_TAB"] = tab
py = sys.executable
p = subprocess.Popen([py, "E6CertChainForge.py"], env=env)
hwnd = None
for _ in range(80):
    time.sleep(0.5)
    found.clear()
    u32.EnumWindows(EnumProc(cb), 0)
    if found:
        hwnd = found[0][0]
        break
time.sleep(2.0)
if not hwnd:
    print("window not found"); p.kill(); sys.exit(1)
out = "shot_dpi%s_tab%s.png" % (scale.replace(".", ""), tab)
print("size:", grab(hwnd, out), "->", out)
p.kill()
