# -*- coding: utf-8 -*-
"""v2.5 GUI 回归：链管理对话框、外部链导入、进度条 / 取消、导入链缺域根的守卫。"""
import os, sys, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import E6CertChainForge as G
import e6forge as fg

fails = []
def chk(name, cond, extra=""):
    print(("[ OK ] " if cond else "[FAIL] ") + name + ("" if not extra else "  -> " + str(extra)[:180]))
    if not cond:
        fails.append(name)

td = tempfile.mkdtemp(prefix="e6v25g_")
fg.CHAIN_STORE = os.path.join(td, "chains")
os.makedirs(fg.CHAIN_STORE, exist_ok=True)
G.CFG_PATH = os.path.join(td, "state.json")
G.EXT_CFG_PATH = os.path.join(td, "config.json")

app = G.App()
app.update()

chk("版本 ≥ v2.5", G.APP_VER >= "v2.5", G.APP_VER)
chk("有链管理方法", hasattr(app, "_manage_chains"))
chk("有导入方法", hasattr(app, "_import_chain_dialog"))
chk("有取消方法", hasattr(app, "_cancel_sign"))
chk("进度条已创建", hasattr(app, "pb_sign"))
chk("取消按钮存在且默认禁用", str(app.btn_sign_cancel["state"]) == "disabled")

# ---------- 导入链并加载
ch = fg.Chain("162", bits=2048).generate()
lp, kp, rp = (os.path.join(td, n) for n in ("l.cer", "l.key", "r.cer"))
open(lp, "wb").write(fg.x509.load_der_x509_certificate(ch.leaf_der).public_bytes(fg.serialization.Encoding.PEM))
open(kp, "wb").write(ch.leaf_key.private_bytes(fg.serialization.Encoding.PEM,
                                               fg.serialization.PrivateFormat.PKCS8,
                                               fg.serialization.NoEncryption()))
open(rp, "wb").write(fg.x509.load_der_x509_certificate(ch.root_der).public_bytes(fg.serialization.Encoding.PEM))
meta = fg.import_chain(lp, kp, rp, note="GUI 测试")
app._load_chain_dir(meta["dir"])
app.update()
chk("导入链可加载进界面", app.chain is not None and app.chain.leaf_der == ch.leaf_der)
rows = app.tree.get_children()
chk("证书表三行都在", len(rows) == 3, len(rows))
chk("域名回填", app.var_dom.get() == "162", app.var_dom.get())
chk("叶子路径已填", app.var_leaf.get().endswith("Signing_Key_162-1-1.cer"), app.var_leaf.get())

# ---------- 只有证书、没有域根：应给提示而不是崩
meta2 = fg.import_chain(lp, kp, None, store=fg.CHAIN_STORE)
app._load_chain_dir(meta2["dir"])
app.update()
chk("无域根链也能加载", app.chain.root_der is None)
tbl = app.tree.get_children()
vals = app.tree.item(tbl[1], "values")
chk("缺域根那行有说明", "没有这张证书" in str(vals[1]), vals[:2])
txt = app.txt_chain.get("1.0", "end")
chk("结构区说明缺域根", "生成不了策略条目" in txt or "没有域根" in txt, txt[:60].replace("\n", " "))

try:
    app._resolve_source.__self__  # noqa
    app.var_src.set("当前链·域根")
    app._resolve_source()
    guard = "没有拒绝"
except ValueError as e:
    guard = "拒绝"
chk("取域根时给明确错误", guard == "拒绝", guard)

# ---------- 进度条与取消
app.var_sign_all = getattr(app, "var_sign_all", None) or __import__("tkinter").BooleanVar(value=True)
app.var_sign_all.set(True)
app._cancel_flag = __import__("threading").Event()
app._cancel_sign()
chk("点取消会置位", app._cancel_flag.is_set())

app.q.put(("prog", (1, 4, "App/B.desktop")))
app._poll()
app.update()
chk("进度条收到进度", float(app.pb_sign["value"]) == 1.0 and float(app.pb_sign["maximum"]) == 4.0,
    (app.pb_sign["value"], app.pb_sign["maximum"]))
chk("状态栏显示进度", "2 / 4" in app.status.get(), app.status.get())

# ---------- 链管理对话框能开起来
app._manage_chains()
app.update()
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
chk("管理对话框已打开", len(tops) >= 1, len(tops))
for w in tops:
    w.destroy()

chk("页签仍是 12 个", len(app.nb.tabs()) == 12, len(app.nb.tabs()))

app.destroy()
shutil.rmtree(td, ignore_errors=True)
print("\n总计 17 项，失败 %d" % len(fails))
sys.exit(1 if fails else 0)
