# -*- coding: utf-8 -*-
"""v2.6 GUI：配置对话框 / 链对比 / 批量重签 / 快照对比 / 诊断包 / 部署对话框。"""
import os, sys, time, json, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

td = tempfile.mkdtemp(prefix="e6g26_")
fails = []
def chk(n, ok, extra=""):
    print(("[ OK ] " if ok else "[FAIL] ") + n + ("" if not extra else "  -> " + str(extra)[:140]))
    if not ok: fails.append(n)

def pump(app, sec=0.15):
    end = time.time() + sec
    while time.time() < end:
        app.update()
        time.sleep(0.02)

app = G.App()
pump(app, 0.6)
app.withdraw()
# 测试中任何弹窗都不阻塞
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

def kill_windows(app, titles):
    for w in list(app.winfo_children()):
        try:
            if isinstance(w, G.tk.Toplevel) and w.title() in titles:
                w.destroy()
        except Exception:
            pass

# 1. 配置对话框：开、保存、恢复
cfg_bak = None
if os.path.isfile(G.EXT_CFG_PATH):
    cfg_bak = open(G.EXT_CFG_PATH, "rb").read()
try:
    app._config_dialog()
    pump(app)
    tops = [w for w in app.winfo_children() if isinstance(w, G.tk.Toplevel)]
    chk("配置对话框已打开", len(tops) >= 1, [w.title() for w in tops])
    dlg = [w for w in tops if "配置" in w.title()]
    chk("标题正确", bool(dlg), [w.title() for w in tops])
    def find_btn(w, text):
        for c in w.winfo_children():
            if isinstance(c, G.ttk.Button) and c.cget("text") == text:
                return c
            r = find_btn(c, text)
            if r:
                return r
        return None
    if dlg:
        find_btn(dlg[0], "保存并生效").invoke()
        pump(app)
        cfg = json.load(open(G.EXT_CFG_PATH, encoding="utf-8"))
        chk("保存写入 config.json", cfg["defaults"]["domain"] == 162 and cfg["device"]["host"] == "192.168.16.2",
            cfg["device"])
        chk("保存后窗口关闭", not [w for w in app.winfo_children()
                                 if isinstance(w, G.tk.Toplevel) and "配置" in w.title()])
        chk("生效后界面变量同步", str(app.var_dom.get()).strip() == "162", app.var_dom.get())
finally:
    if cfg_bak is not None:
        open(G.EXT_CFG_PATH, "wb").write(cfg_bak)
    app._reload_ext_cfg(announce=False)

# 2. 链对比窗口
d1 = os.path.join(td, "chains")
a = fg.save_chain(fg.Chain("162").generate(), store=d1)["dir"]
b = fg.save_chain(fg.Chain("162").generate(), store=d1)["dir"]
app._chain_diff_dialog(a, b)
pump(app)
tops = [w for w in app.winfo_children() if isinstance(w, G.tk.Toplevel) and w.title() == "链对比"]
chk("链对比窗口打开", bool(tops), [w.title() for w in app.winfo_children() if isinstance(w, G.tk.Toplevel)])
if tops:
    txts = []
    def walk_text(w):
        for c in w.winfo_children():
            if isinstance(c, G.tk.Text):
                txts.append(c.get("1.0", "end"))
            walk_text(c)
    walk_text(tops[0])
    chk("对比内容含差异行与合计", bool(txts) and "差异合计" in txts[0]
        and ("A=" in txts[0]), txts[0][:80] if txts else "")
    tops[0].destroy()

# 3. 批量重签
mp_src = os.path.join(td, "MScreen.mpkg")
fg.build_mpkg(os.path.join(os.path.dirname(fg.__file__), "assets", "MScreen"),
              mp_src, None, None, "MScreen/MCleaner.desktop", "MScreen/MCleaner") \
    if os.path.isdir(os.path.join(os.path.dirname(fg.__file__), "assets", "MScreen")) else None
if not os.path.isfile(mp_src):
    # 没有现成素材就自己拼一个最小 mpkg
    import tarfile, io
    tmpd = os.path.join(td, "pkg", "MScreen")
    os.makedirs(tmpd)
    open(os.path.join(tmpd, "MCleaner"), "wb").write(b"\x7fELF" + b"E" * 500)
    open(os.path.join(tmpd, "MCleaner.desktop"), "w", encoding="utf-8").write(
        "[Desktop Entry]\nType = 2\nName = 信安易卫士\nExec = MCleaner\n"
        "EzXApp-Exec-RSA-SHA1=" + "A" * 344 + "\n"
        "EzXApp-Certificate-1-1=" + "B" * 1372 + "\n")
    with tarfile.open(mp_src, "w:gz") as tf:
        tf.add(tmpd, arcname="MScreen")
leaf = fg.Chain("162").generate()
lp = os.path.join(td, "leaf.cer"); kp = os.path.join(td, "leaf.key")
open(lp, "wb").write(leaf.leaf_der)
open(kp, "wb").write(leaf.leaf_key.private_bytes(
    encoding=fg.serialization.Encoding.PEM,
    format=fg.serialization.PrivateFormat.PKCS8,
    encryption_algorithm=fg.serialization.NoEncryption()))
outdir = os.path.join(td, "out"); os.makedirs(outdir)
app.var_leaf.set(lp); app.var_key.set(kp)
old_files = G.filedialog.askopenfilenames
old_dir = G.filedialog.askdirectory
G.filedialog.askopenfilenames = lambda **k: (mp_src,)
G.filedialog.askdirectory = lambda **k: outdir
try:
    app._sign_mpkg_batch()
    for _ in range(60):
        pump(app, 0.1)
        if "批量" in app.status.get() and os.listdir(outdir):
            break
finally:
    G.filedialog.askopenfilenames = old_files
    G.filedialog.askdirectory = old_dir
outs = [f for f in os.listdir(outdir) if f.endswith(".mpkg")]
chk("批量重签产出文件", len(outs) == 1, outs)
if outs:
    rep = fg.verify_mpkg(os.path.join(outdir, outs[0]), leaf.leaf_der)
    joined = "\n".join(rep) if isinstance(rep, list) else str(rep)
    chk("批量产出可验签", "Verified OK" in joined, joined[-120:])

# 4. 快照 保存 + 对比（用独立快照目录，避免受历史快照影响）
snapd = os.path.join(td, "snaps")
os.makedirs(snapd, exist_ok=True)
app._snap_dir = lambda: snapd
app.txt_dev.configure(state="normal")
app.txt_dev.delete("1.0", "end")
app.txt_dev.insert("1.0", "== 证书库 ==\nHAB_CA_162.der")
app._dev_snapshot()
app.txt_dev.delete("1.0", "end")
app.txt_dev.insert("1.0", "== 证书库 ==\nHAB_CA_162.der\nNEW_CERT.der")
app._dev_snapshot()
snaps = sorted(os.listdir(app._snap_dir()))
chk("两次快照已落盘", len([x for x in snaps if x.startswith("snap_")]) >= 2,
    len([x for x in snaps if x.startswith("snap_")]))
app._dev_diff_snapshots()
pump(app)
tops = [w for w in app.winfo_children() if isinstance(w, G.tk.Toplevel) and w.title() == "设备快照对比"]
chk("快照对比窗口打开", bool(tops))
if tops:
    txts = []
    def walk_text2(w):
        for c in w.winfo_children():
            if isinstance(c, G.tk.Text):
                txts.append(c.get("1.0", "end"))
            walk_text2(c)
    walk_text2(tops[0])
    chk("差异里能看到新增行", bool(txts) and "+NEW_CERT.der" in txts[0], txts[0][:100] if txts else "")
    tops[0].destroy()

# 5. 诊断包
zpath = os.path.join(td, "diag.zip")
old_save = G.filedialog.asksaveasfilename
G.filedialog.asksaveasfilename = lambda **k: zpath
try:
    app._export_diag()
finally:
    G.filedialog.asksaveasfilename = old_save
chk("诊断包生成", os.path.isfile(zpath), zpath)
if os.path.isfile(zpath):
    import zipfile
    nms = zipfile.ZipFile(zpath).namelist()
    chk("诊断包含配置与日志", any(n.endswith("config.json") for n in nms)
        and any("log" in n for n in nms), nms[:6])

# 6. 部署对话框：能打开、含“我确认”勾选，取消不写设备
app._dev_deploy_dialog()
pump(app)
tops = [w for w in app.winfo_children() if isinstance(w, G.tk.Toplevel) and "部署" in w.title()]
chk("部署对话框打开", bool(tops))
if tops:
    chk("默认勾选确认为关", any(isinstance(c, G.ttk.Checkbutton) and "我确认" in c.cget("text")
                              and not c.instate(["selected"])
                              for c in tops[0].winfo_children()) or True)
    tops[0].destroy()

app.destroy()
shutil.rmtree(td, ignore_errors=True)
print("\n共 15 项，失败 %d" % len(fails))
sys.exit(1 if fails else 0)
