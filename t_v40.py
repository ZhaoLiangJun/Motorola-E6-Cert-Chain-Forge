# -*- coding: utf-8 -*-
"""v4.0 冒烟：子集重签、链 zip 往返、日志过滤、PFX 导入。"""
import os, sys, tempfile, time, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G
import tkinter.simpledialog as sd

G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None
G.App._ask_pwd = lambda self, *a, **k: ""
G.messagebox.askyesno = lambda *a, **k: True

tmp = tempfile.mkdtemp(prefix="e6_v40_")
app = G.App(); app.update(); app.withdraw()

# 1) 子集重签
mpkg = os.path.abspath(r"output_demo\Signed_Mscreen_E6_1.2_repacked.mpkg")
app._load_input_path(mpkg); app.update()
chain_dir = fg.list_chains()[0]["dir"]
app._load_chain_dir(chain_dir); app.update()
app.var_sign_all.set(False)
app._sign_sel = ["MCleaner/MCleaner.desktop"]
out = os.path.join(tmp, "subset.mpkg")
G.filedialog.asksaveasfilename = lambda *a, **k: out
app._sign_mpkg()
for _ in range(120):
    app.update(); time.sleep(0.1)
    if os.path.isfile(out) and os.path.getsize(out) > 0:
        break
assert os.path.isfile(out), "子集重签没输出"
r = fg.open_mpkg(out)
print("[OK] 子集重签：%s（%d B）" % (os.path.basename(out), os.path.getsize(out)))

# 2) 链 zip 往返
zpath = os.path.join(tmp, "chain.zip")
G.filedialog.asksaveasfilename = lambda *a, **k: zpath
app._export_chain_zip()
assert os.path.isfile(zpath), "zip 没生成"
name = os.path.basename(os.path.normpath(chain_dir))
shutil.rmtree(chain_dir, ignore_errors=True)   # 先搬走，验证从 zip 恢复
G.filedialog.askopenfilename = lambda *a, **k: zpath
app._import_chain_zip()
assert os.path.isdir(chain_dir), "导入后目录不存在"
print("[OK] 链 zip 往返：%s（%.1f KB）" % (os.path.basename(zpath), os.path.getsize(zpath) / 1024.0))

# 3) 日志过滤
for i in range(20):
    app.log("测试行 %d alpha" % i if i % 2 else "测试行 %d beta" % i)
app.var_log_filter.set("alpha")
app._apply_log_filter()
txt = app.txt_log.get("1.0", "end")
assert "alpha" in txt and "beta" not in txt, txt[:200]
app.var_log_filter.set("")
app._apply_log_filter()
print("[OK] 日志过滤：只留 alpha 行")

# 4) PFX 导入
pfx = os.path.join(tmp, "t.pfx")
ch = fg.load_chain(chain_dir)
fg.make_pfx(ch.leaf_der, ch.leaf_key, pfx, password=None)
sd.askstring = lambda *a, **k: ""
G.filedialog.askopenfilename = lambda *a, **k: pfx
app.var_out.set(tmp)
app._pfx_import()
assert app.var_leaf.get().endswith(".cert.pem") and os.path.isfile(app.var_leaf.get()), app.var_leaf.get()
print("[OK] PFX 导入：%s" % os.path.basename(app.var_leaf.get()))
print("ALL OK ->", tmp)
