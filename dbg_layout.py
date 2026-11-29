# -*- coding: utf-8 -*-
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.nb.select(6)
for _ in range(20): app.update(); time.sleep(0.03)
f = app.nb.nametowidget(app.nb.select())
print("window:", app.winfo_width(), app.winfo_height())
print("tab6 frame:", f.winfo_width(), f.winfo_height(), "req:", f.winfo_reqwidth(), f.winfo_reqheight())
for w in f.winfo_children():
    print("  child", w.winfo_class(), w.winfo_y(), w.winfo_height(), "req", w.winfo_reqheight(),
          (w.cget("text") if w.winfo_class() in ("TFrame",) else "")[:0])
print("policy text:", app.txt_policy.winfo_height(), "plog:", app.txt_plog.winfo_height())
app.destroy()
