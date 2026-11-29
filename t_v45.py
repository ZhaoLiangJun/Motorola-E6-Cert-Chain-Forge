# -*- coding: utf-8 -*-
"""v4.5 冒烟：独立验签、备份还原、设备配置档、重试、日志导出、窗口构建。"""
import os, sys, time, tempfile, json, zipfile, shutil, tarfile, base64
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

tmp = tempfile.mkdtemp(prefix="e6_v45_")
fg.CHAIN_STORE = os.path.join(tmp, "chains")
os.makedirs(fg.CHAIN_STORE, exist_ok=True)
G.CFG_PATH = os.path.join(tmp, "config.json")
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: print("WARN", a[1] if len(a) > 1 else a)
G.messagebox.askyesno = lambda *a, **k: True
G.filedialog.asksaveasfilename = lambda *a, **k: os.path.join(tmp, "log.txt")

# ---- 1 独立验签（库 + 实测一个真包）----
c = fg.Chain("162", extend_validity=True).generate()
data = b"\x7fELF" + b"Z" * 500
sig_b64 = base64.b64encode(fg.sign_sha1(c.leaf_key, data)).decode()
det = fg.verify_signature_detail(sig_b64, c.leaf_der, data)
assert det["verified"] and det["ff_count"] >= 8 and det["digest_ok"]
bad = fg.verify_signature_detail(sig_b64, c.leaf_der, data + b"x")
assert not bad["verified"]
print("[OK] 独立验签：签名块 FF×%d，篡改后不通过" % det["ff_count"])

mpkg = os.path.abspath(r"output_demo\Signed_Mscreen_E6_1.2_repacked.mpkg")
m = fg.open_mpkg(mpkg)
keys = fg.parse_desktop(m["desktop_text"])
exe = m["exec"]
with tarfile.open(mpkg, "r:*") as tf:
    raw = None
    for mem in tf.getmembers():
        if mem.isfile() and mem.name.split("/")[-1] == exe:
            raw = tf.extractfile(mem).read()
            break
d2 = fg.verify_signature_detail(keys["EzXApp-Exec-RSA-SHA1"], base64.b64decode(keys["EzXApp-Certificate-1-1"]), raw)
print("[OK] 真包验签：%s（%d bit）" % ("Verified OK" if d2["verified"] else "未通过", d2["modulus_bits"]))
assert d2["verified"] and len(d2["block_hex"]) == 512

app = G.App(); app.update(); app.withdraw()
app._hist_add("sign", pkg="demo.mpkg", chain="162", out="demo_signed.mpkg")

# ---- 3 设备配置档 ----
app.var_dev_host.set("10.0.0.9"); app.var_dev_port.set("23")
app.var_dev_user.set("root"); app.var_dev_pwd.set("pw1")
app.cfg["devices"] = [{"name": "机房A", "host": "10.0.0.9", "port": "23", "user": "root", "pwd": "pw1"}]
G.save_cfg(app.cfg)
app._refresh_dev_profiles()
assert "机房A" in app.cb_dev_profile.cget("values")
app.var_dev_profile.set("机房A")
app.var_dev_host.set("0.0.0.0")
app._dev_apply_profile()
assert app.var_dev_host.get() == "10.0.0.9"
print("[OK] 设备配置档：下拉可选、选中回填")

# ---- 6 导出日志 ----
app.log("v45 导出测试行")
app._export_log()
assert os.path.getsize(os.path.join(tmp, "log.txt")) > 0
print("[OK] 日志导出")

# ---- 5 重试失败项 ----
app._batch_failed = [mpkg]
app._batch_outdir = tmp
called = {}
app._sign_mpkg_batch = lambda files=None, outdir=None: called.update(f=files, d=outdir)
app._retry_batch()
assert called.get("f") == [mpkg]
print("[OK] 重试失败项：参数正确传回")

# ---- 2 备份还原 ----
src_chain = os.path.join(fg.CHAIN_STORE, "c_test", "leaf.der")
os.makedirs(os.path.dirname(src_chain), exist_ok=True)
open(src_chain, "wb").write(c.leaf_der)
zp = os.path.join(tmp, "bk.zip")
with zipfile.ZipFile(zp, "w") as z:
    z.write(src_chain, "chains/c_test/leaf.der")
    z.writestr("config.json", json.dumps({"hello": 1}))
    z.writestr("../evil.txt", "x")
G.filedialog.askopenfilename = lambda *a, **k: zp
shutil.rmtree(fg.CHAIN_STORE)
app._restore_backup()
assert os.path.isfile(src_chain), "链未恢复"
assert "evil" not in "".join(os.listdir(tmp))
print("[OK] 备份还原：链文件回到原位，越界条目被跳过")

# ---- 窗口构建 ----
app._sig_verify_dialog(); app.update()
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
assert tops
tops[-1].destroy()
app._history_dialog(); app.update()
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
assert tops
tops[-1].destroy()
print("[OK] 独立验签 / 历史窗口可构建")

print("ALL OK")
