# -*- coding: utf-8 -*-
"""把 ④ 页里遗留的“新建 .desktop”表单整段剪掉（该表单挪到 ⑤ 页）。"""
import io

P = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\E6CertChainForge.py"
t = io.open(P, encoding="utf-8").read()

START = '        self.var_nd_file = tk.StringVar(value="IDE.desktop")'
END = '        self.txt_sign = self._frame_text(wrap, height=8)\n'

i = t.index(START)
j = t.index(END, i) + len(END)
removed = t[i:j]
t = t[:i] + t[j:]
io.open(P, "w", encoding="utf-8").write(t)
print("removed %d chars, %d lines" % (len(removed), removed.count("\n")))
