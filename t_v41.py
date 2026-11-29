# -*- coding: utf-8 -*-
"""v4.1 冒烟：勾选随包清空、输出防覆盖、预检拦截。"""
import os, sys, time, shutil, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

tmp = tempfile.mkdtemp(prefix="e6_v41_")
mpkg = os.path.abspath(r"output_demo\Signed_Mscreen_E6_1.2_repacked.mpkg")
copy2 = os.path.join(tmp, "another.mpkg")
shutil.copy2(mpkg, copy2)

app = G.App(); app.update(); app.withdraw()
app._load_input_path(mpkg)
app._sign_sel = ["MCleaner/MCleaner.desktop"]
app._refresh_sign_sel_label()
assert "已勾选 1 个" in app.lbl_sign_sel.cget("text"), app.lbl_sign_sel.cget("text")
app._load_input_path(copy2)
assert app._sign_sel == [], app._sign_sel
assert "已勾选：无" in app.lbl_sign_sel.cget("text")
print("[OK] 换包自动清空勾选 + 标签更新")

# 输出防覆盖
app._load_chain_dir(fg.list_chains()[0]["dir"]); app.update()
app._sign_sel = []
app.var_sign_all.set(True)
out = os.path.join(tmp, "same.mpkg")
open(out, "wb").write(b"x" * 10)
G.filedialog.asksaveasfilename = lambda *a, **k: out
app._sign_mpkg()
for _ in range(120):
    app.update(); time.sleep(0.1)
    if len([f for f in os.listdir(tmp) if f.startswith("same")]) > 1:
        break
names = [f for f in os.listdir(tmp) if f.startswith("same")]
assert len(names) > 1, names
print("[OK] 输出防覆盖：%s" % sorted(names))

# 推送拦截
class FakeT:
    def __init__(self, *a, **k): pass
    def login(self): return True
    def run(self, l, wait=2): return "OK\n"
    def run_script(self, sc, wait=4): return "PUSH_BLOCKED\r\n"
    def close(self): pass

G.DevTelnet = FakeT
app._load_chain_dir(fg.list_chains()[0]["dir"]); app.update()
app.txt_policy.configure(state="normal")
app.txt_policy.delete("1.0", "end")
app.txt_policy.insert("1.0", "domain: 162\nrootcert: AAAA\n")
app._policy_dev("push")
for _ in range(50):
    app.update(); time.sleep(0.1)
log = app.txt_log.get("1.0", "end")
assert "推送被拦" in log, log[-300:]
print("[OK] 不可写时推送被拦")
print("ALL OK")
