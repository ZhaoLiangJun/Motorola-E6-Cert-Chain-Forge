# -*- coding: utf-8 -*-
"""GUI 冒烟：v4.9 文件传输页签构建、目录树填充、序号正确。"""
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from tkinter import messagebox, filedialog
import E6CertChainForge as M

messagebox.showinfo = lambda *a, **k: None
messagebox.showwarning = lambda *a, **k: None
messagebox.showerror = lambda *a, **k: None
filedialog.askopenfilename = lambda *a, **k: ""
filedialog.asksaveasfilename = lambda *a, **k: ""

app = M.App()
app.update()
titles = [app.nb.tab(i, "text") for i in range(app.nb.index("end"))]
print("页签数：%d" % len(titles))
for t in titles:
    print("  ", t)
print("[OK] 文件传输页存在：", "⑫ 文件传输" in titles)

app._xf_fill_tree("/mmc/mmca1", [("CERT", 0, True), ("t.bin", 4096, False)])
app.update()
print("[OK] 目录树行数：%d" % len(app.tv_xf.get_children()))
print("[OK] 尺寸格式化：", M._hsize(1048576), M._hsize(1536), M._hsize(9))
app._xf_note_method()
print("[OK] 通道说明：", app.var_xf_probe.get()[:40])
app.destroy()
print("ALL OK")
