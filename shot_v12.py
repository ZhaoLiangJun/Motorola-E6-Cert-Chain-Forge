# -*- coding: utf-8 -*-
"""启动 EXE 并 PrintWindow 截图（按标题精确匹配，避免截到别的窗口）。"""
import ctypes, ctypes.wintypes as w, os, subprocess, sys, time
from ctypes import wintypes

try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    try:
        u32.SetProcessDPIAware()
    except Exception:
        pass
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
    t = buf.value
    if "证书链" in t and "摩托罗拉" in t:
        found.append((hwnd, t))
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
    g32.DeleteObject(bmp)
    g32.DeleteDC(mdc)
    u32.ReleaseDC(hwnd, hdc)
    from PIL import Image
    img = Image.frombuffer("RGBA", (W, H), buf.raw, "raw", "BGRA", 0, 1)
    img = img.convert("RGB")
    if W > 1240:
        img = img.resize((1240, int(H * 1240 / W)))
    img.save(out)
    return W, H

tab = sys.argv[1]
env = dict(os.environ)
env["E6_TAB"] = tab
exe = os.path.abspath(os.path.join("dist", "摩托罗拉E6证书管理工具.exe"))
p = subprocess.Popen([exe], env=env)
hwnd = None
for _ in range(120):
    time.sleep(0.5)
    found.clear()
    u32.EnumWindows(EnumProc(cb), 0)
    if found:
        hwnd = found[0][0]
        break
time.sleep(2.0)
if not hwnd:
    print("window not found")
    p.kill()
    sys.exit(1)
out = "shot_v12_tab%s.png" % tab
print("title:", found[0][1], "size:", grab(hwnd, out), "->", out)
p.kill()
# 等本进程窗口真正消失，避免下一次截图截到残留窗口
for _ in range(40):
    time.sleep(0.25)
    if p.poll() is not None:
        found.clear()
        u32.EnumWindows(EnumProc(cb), 0)
        if not found:
            break
