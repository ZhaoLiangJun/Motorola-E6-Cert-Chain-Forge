# -*- coding: utf-8 -*-
"""v3.9 冒烟：最近文件、载入包、签名报告。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None
G.messagebox.askyesno = lambda *a, **k: True
G.os.startfile = lambda *a, **k: None

app = G.App(); app.update(); app.withdraw()
mpkg = os.path.abspath(r"output_demo\Signed_Mscreen_E6_1.2_repacked.mpkg")

app._load_input_path(mpkg)
app.update()
txt = app.txt_sign.get("1.0", "end")
assert "包内桌面项" in txt, txt[:120]
assert app.cfg.get("recent") and app.cfg["recent"][0] == mpkg, app.cfg.get("recent")
print("[OK] 载入包 + 最近文件记录")

# 载入链
chains = fg.list_chains()
d = chains[0]["dir"]
app._load_chain_dir(d)
app.update()
out = app.var_out.get().strip() if hasattr(app, "var_out") else ""
if not out or not os.path.isdir(out):
    out = os.getcwd()
    app.var_out.set(out)
app._last_sign = {"src": mpkg, "out": mpkg + ".signed", "desktop": "MCleaner/MCleaner.desktop",
                  "exe": "MCleaner", "exe_sha1": "A" * 40, "cert_sha1": "B" * 40,
                  "sig_len": 344, "when": "2026-11-19 20:30:00"}
app._last_verify = "Verified OK\n结构 OK"
app._make_report()
reps = [f for f in os.listdir(out) if f.startswith("签名报告_")]
assert reps, "报告没生成"
p = os.path.join(out, reps[0])
h = open(p, encoding="utf-8").read()
assert "当前证书链" in h and "最近一次重签" in h and "Verified OK" in h
print("[OK] 签名报告生成：%s（%d B）" % (os.path.basename(p), len(h)))
os.remove(p)
print("ALL OK")
