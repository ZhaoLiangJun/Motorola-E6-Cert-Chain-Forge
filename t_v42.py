# -*- coding: utf-8 -*-
"""v4.2/4.3 冒烟。"""
import os, sys, time, tempfile, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G
import tkinter.simpledialog as sd

G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None
G.App._ask_pwd = lambda self, *a, **k: ""
G.messagebox.askyesno = lambda *a, **k: False   # 链 zip 默认不含私钥

tmp = tempfile.mkdtemp(prefix="e6_v42_")
app = G.App(); app.update(); app.withdraw()
app._load_chain_dir(fg.list_chains()[0]["dir"]); app.update()
mpkg = os.path.abspath(r"output_demo\Signed_Mscreen_E6_1.2_repacked.mpkg")
app._load_input_path(mpkg)
app.var_sign_all.set(True)
out = os.path.join(tmp, "s.mpkg")
G.filedialog.asksaveasfilename = lambda *a, **k: out
app._sign_mpkg()
txt = ""
for _ in range(300):
    app.update(); time.sleep(0.1)
    txt = app.txt_sign.get("1.0", "end")
    if "设备判据自检" in txt:
        break
txt = app.txt_sign.get("1.0", "end")
assert "设备判据自检" in txt, txt[-300:]
print("[OK] 签名后自动设备判据")

assert app._recent_kind("a.cer") == "证书" and app._recent_kind("a.pfx") == "PFX"
print("[OK] 最近文件分类")

z = os.path.join(tmp, "c.zip")
G.filedialog.asksaveasfilename = lambda *a, **k: z
app._export_chain_zip()
names = zipfile.ZipFile(z).namelist()
assert not any("/keys/" in n for n in names), names
assert any(n.endswith("说明.txt") for n in names)
print("[OK] 链 zip 不含私钥（含说明.txt）")

# pfx：加密私钥落盘
pfx = os.path.join(tmp, "t.pfx")
ch = fg.load_chain(fg.list_chains()[0]["dir"])
fg.make_pfx(ch.leaf_der, ch.leaf_key, pfx, password=None)
seq = {"n": 0}
def ask(*a, **k):
    seq["n"] += 1
    return "" if seq["n"] == 1 else "pass1234"
G.App._ask_pwd = lambda self, *a, **k: ask()
G.filedialog.askopenfilename = lambda *a, **k: pfx
app.var_out.set(tmp)
app._pfx_import()
kp = app.var_key.get()
data = open(kp, "rb").read()
assert b"ENCRYPTED" in data, data[:80]
print("[OK] PFX 导入私钥已加密落盘")

# ④ 追加被拦
class FakeT:
    def __init__(self, *a, **k): pass
    def login(self): return True
    def run(self, l, wait=2): return "REG_BLOCKED\n"
    def run_script(self, sc, wait=4): return "x\r\n"
    def close(self): pass
G.DevTelnet = FakeT
app._reg_bundle = {}; app._reg_build()
app.var_reg_id.set("E6TEST")
app._reg_push_device()
for _ in range(40):
    app.update(); time.sleep(0.1)
log = app.txt_log.get("1.0", "end")
assert "追加被拦" in log, log[-300:]
print("[OK] ④ 目标不可写时追加被拦")
print("ALL OK")
