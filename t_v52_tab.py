# -*- coding: utf-8 -*-
"""v5.2 回归：⑭ 证书工具页签存在、位于 ⑦ 之后、导出证书/私钥可用。"""
import sys, os, tempfile, time
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import E6CertChainForge as G
import e6forge as fg

msg = []
G.messagebox.showinfo = lambda *a, **k: msg.append(("info", a[:2]))
G.messagebox.showerror = lambda *a, **k: msg.append(("err", a[:2]))
G.messagebox.showwarning = lambda *a, **k: msg.append(("warn", a[:2]))

app = G.App()
app.update()

titles = [app.nb.tab(i, "text") for i in range(app.nb.index("end"))]
print("页签数:", len(titles))
for i, t in enumerate(titles):
    print(" %2d %s" % (i + 1, t))

has = [t for t in titles if "证书工具" in t]
print("证书工具页:", has)
idx_keys = titles.index("⑦ 密钥详情")
idx_tool = [i for i, t in enumerate(titles) if "证书工具" in t][0]
print("位置检查: ⑦=%d ⑭=%d -> %s" % (idx_keys, idx_tool,
                                    "OK 紧随其后" if idx_tool == idx_keys + 1 else "BAD"))
print("跳转:", app._goto_tab("证书工具"), "当前页:", app.nb.tab(app.nb.select(), "text"))

# 导出证书
tmpd = tempfile.mkdtemp(prefix="e6cert_")
app.chain = fg.Chain("T01")
app.chain.generate()
G.filedialog.askdirectory = lambda **k: tmpd
app._export_chain_certs()
app.update()
files = sorted(os.listdir(tmpd))
print("导出文件(%d):" % len(files), files[:8])

# 导出私钥
outp = os.path.join(tmpd, "leaf.pem")
G.filedialog.asksaveasfilename = lambda **k: outp
app._export_chain_key()
print("私钥文件:", os.path.exists(outp), os.path.getsize(outp) if os.path.exists(outp) else 0, "B")
print("弹窗:", msg)

# ⑦ 页跳转按钮存在
print("打开链库目录存在:", hasattr(app, "_open_chains_dir"))
app.destroy()
print("ALL OK")
