# -*- coding: utf-8 -*-
"""在源码模式下打开 ⑥ 页，切到“十六进制 + 十进制”并截图。"""
import ctypes, ctypes.wintypes as w, time
from ctypes import wintypes
import E6CertChainForge as g

u32 = ctypes.windll.user32
g32 = ctypes.windll.gdi32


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

    bi = BIH(ctypes.sizeof(BIH), W, -H, 1, 32, 0, 0, 0, 0, 0)
    buf = ctypes.create_string_buffer(W * H * 4)
    g32.GetDIBits(mdc, bmp, 0, H, buf, ctypes.byref(bi), 0)
    g32.DeleteObject(bmp)
    g32.DeleteDC(mdc)
    u32.ReleaseDC(hwnd, hdc)
    from PIL import Image
    Image.frombuffer("RGBA", (W, H), buf.raw, "raw", "BGRA", 0, 1).convert("RGB").save(out)
    return W, H


app = g.App()
app.nb.select(7)
app.var_src.set("官方·固件域根")
app.cmb_src.event_generate("<<ComboboxSelected>>")
app.update()
app.var_radix.set("十六进制 + 十进制")
app.cmb_radix.event_generate("<<ComboboxSelected>>")
app.update()
time.sleep(0.6)
app.update()

h = int(app.winfo_id())
par = u32.GetParent(h)
while par:
    h = par
    par = u32.GetParent(h)
print("size:", grab(h, "shot_v12_keys_dec.png"))
app.destroy()
