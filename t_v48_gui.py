# -*- coding: utf-8 -*-
"""GUI 冒烟：推送对话框能构建（FTP/telnet 单选、进度条），不弹真窗卡死。"""
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from tkinter import messagebox, filedialog
import E6CertChainForge as M

messagebox.showinfo = lambda *a, **k: None
messagebox.showwarning = lambda *a, **k: None
messagebox.showerror = lambda *a, **k: None
messagebox.askyesno = lambda *a, **k: True
filedialog.askopenfilename = lambda *a, **k: ""

app = M.App()
app.update()
app._push_mpkg_dialog()
app.update()
print("[OK] 推送对话框可构建；进度控件：", bool(getattr(app, "_push_pb", None)))
app.destroy()
print("ALL OK")
