# -*- coding: utf-8 -*-
"""截 ⑭ 证书工具页，供用户确认布局。"""
import sys, time
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import E6CertChainForge as G

G.messagebox.showinfo = lambda *a, **k: None
app = G.App()
app.update()
app.state("zoomed")
app.update()
app._goto_tab("证书工具")
for _ in range(12):
    app.update()
    time.sleep(0.15)
try:
    from PIL import ImageGrab
    x, y = app.winfo_rootx(), app.winfo_rooty()
    w, h = app.winfo_width(), app.winfo_height()
    ImageGrab.grab(bbox=(x, y, x + w, y + h)).save(r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\shot_v52_tab14.png")
    print("SHOT_OK", w, h)
except Exception as e:
    print("SHOT_FAIL", e)
app.destroy()
