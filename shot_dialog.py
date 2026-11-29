# -*- coding: utf-8 -*-
"""截图两个新对话框：证书/私钥查看器、密文解析器（源码版运行，PIL 抓屏）。"""
import os
import sys
import time

import E6CertChainForge as g
import e6forge as fg
from PIL import ImageGrab

outdir = os.path.dirname(os.path.abspath(__file__))
g.CFG_PATH = os.path.join(outdir, "_shot_cfg.json")
fg.CHAIN_STORE = os.path.join(outdir, "_shot_chains")


def grab(win, name):
    win.lift()
    win.attributes("-topmost", True)
    for _ in range(6):
        win.update()
        time.sleep(0.2)
    win.update_idletasks()
    x, y = win.winfo_rootx(), win.winfo_rooty()
    w, h = win.winfo_width(), win.winfo_height()
    img = ImageGrab.grab(bbox=(x, y, x + w, y + h))
    path = os.path.join(outdir, name)
    img.save(path)
    print("saved", path, (w, h))


app = g.App()
app.update()
ch = fg.Chain("162").generate()
app.chain = ch
app.var_out.set(os.path.join(outdir, "_shot_out"))

try:
    app._view_chain_files()
except Exception as e:
    print("viewer fail", e)
time.sleep(0.6)
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
if tops:
    grab(tops[-1], "shot_v21_certs.png")
else:
    print("no viewer window")

app._cipher_dialog()
time.sleep(0.6)
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
if tops:
    grab(tops[-1], "shot_v21_cipher.png")
else:
    print("no cipher window")

app.destroy()
print("done", sys.platform)
