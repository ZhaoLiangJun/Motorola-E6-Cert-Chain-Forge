# -*- coding: utf-8 -*-
"""v4.4 冒烟：范围下拉、历史、会话日志、整体备份、向导窗口可构建。"""
import os, sys, time, tempfile, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None
G.messagebox.askyesno = lambda *a, **k: True

app = G.App(); app.update(); app.withdraw()
app._load_chain_dir(fg.list_chains()[0]["dir"]); app.update()

# 7 范围下拉
for val, want in (("默认项（包内那一个）", "default"), ("全部 .desktop", "all"), ("勾选项（自己挑）", "pick")):
    app.var_sign_scope.set(val)
    assert app._sign_scope() == want, (val, app._sign_scope())
print("[OK] 签名范围下拉 3 档映射正确")

# 4 会话日志
app.log("v44 selftest 日志落盘检查")
assert app._session_log and os.path.isfile(app._session_log), app._session_log
assert "日志落盘检查" in open(app._session_log, encoding="utf-8").read()
print("[OK] 会话日志落盘：%s" % os.path.basename(app._session_log))

# 2 历史
app._hist_add("sign", pkg="demo.mpkg", chain="162-6A5", out="demo_signed.mpkg")
rec = json.loads(open(app._hist_path(), encoding="utf-8").read().strip().splitlines()[-1])
assert rec["pkg"] == "demo.mpkg" and rec["kind"] == "sign"
print("[OK] history.jsonl 可写可读")

# 5 整体备份
z = os.path.join(tempfile.gettempdir(), "e6backup_test.zip")
G.filedialog.asksaveasfilename = lambda *a, **k: z
app._backup_all()
assert os.path.isfile(z) and os.path.getsize(z) > 1000
import zipfile
names = zipfile.ZipFile(z).namelist()
assert any(n.startswith("chains/") for n in names)
print("[OK] 整体备份 zip：%d 个条目" % len(names))

# 1 向导窗口可构建
app._wizard_dialog()
app.update(); time.sleep(0.2)
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
assert tops, "向导窗口没有创建"
tops[-1].destroy()
print("[OK] 一键全流程向导窗口可构建")

# 3 目录对比窗口可构建
app._dir_compare_dialog()
app.update(); time.sleep(0.2)
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
assert tops, "目录对比窗口没有创建"
tops[-1].destroy()
print("[OK] 目录对比窗口可构建")
print("ALL OK")
