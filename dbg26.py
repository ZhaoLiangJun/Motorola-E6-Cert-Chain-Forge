# -*- coding: utf-8 -*-
"""分段定位：哪一步会卡住（每步打点并写文件，避免窗口阻塞看不到输出）。"""
import os, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dbg26.txt")

def mark(s):
    with open(LOG, "a", encoding="utf-8") as f:
        f.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), s))

mark("start")
try:
    import e6forge as fg
    import E6CertChainForge as G
    mark("imported")
    # 让 messagebox 不阻塞：改成记录
    G.messagebox.showinfo = lambda *a, **k: mark("showinfo: %s" % (a,))
    G.messagebox.showwarning = lambda *a, **k: mark("showwarning: %s" % (a,))
    G.messagebox.showerror = lambda *a, **k: mark("showerror: %s" % (a,))
    app = G.App()
    mark("app built")
    app.update()
    app.withdraw()

    import tempfile, shutil
    td = tempfile.mkdtemp(prefix="e6dbg_")
    d1 = os.path.join(td, "chains")
    a = fg.save_chain(fg.Chain("162").generate(), store=d1)["dir"]
    b = fg.save_chain(fg.Chain("162").generate(), store=d1)["dir"]
    app._chain_diff_dialog(a, b); app.update(); mark("chain diff ok")
    for w in app.winfo_children():
        if isinstance(w, G.tk.Toplevel):
            w.destroy()

    import tarfile
    mp_src = os.path.join(td, "MScreen.mpkg")
    tmpd = os.path.join(td, "pkg", "MScreen"); os.makedirs(tmpd)
    open(os.path.join(tmpd, "MCleaner"), "wb").write(b"\x7fELF" + b"E" * 500)
    open(os.path.join(tmpd, "MCleaner.desktop"), "w", encoding="utf-8").write(
        "[Desktop Entry]\nType = 2\nName = 信安易卫士\nExec = MCleaner\n")
    with tarfile.open(mp_src, "w:gz") as tf:
        tf.add(tmpd, arcname="MScreen")
    leaf = fg.Chain("162").generate()
    lp = os.path.join(td, "leaf.cer"); kp = os.path.join(td, "leaf.key")
    open(lp, "wb").write(leaf.leaf_der)
    open(kp, "wb").write(leaf.leaf_key.private_bytes(
        encoding=fg.serialization.Encoding.PEM,
        format=fg.serialization.PrivateFormat.PKCS8,
        encryption_algorithm=fg.serialization.NoEncryption()))
    app.var_leaf.set(lp); app.var_key.set(kp)
    try:
        der, key = app._load_leaf_key(); mark("leaf key ok %d %s" % (len(der), type(key).__name__))
    except Exception as e:
        mark("leaf key FAIL %r" % e)
    outdir = os.path.join(td, "out"); os.makedirs(outdir)
    G.filedialog.askopenfilenames = lambda **k: (mp_src,)
    G.filedialog.askdirectory = lambda **k: outdir
    app._sign_mpkg_batch(); mark("batch started")
    for i in range(80):
        app.update(); time.sleep(0.05)
    mark("batch status: %s / files %s" % (app.status.get(), os.listdir(outdir)))

    app.txt_dev.configure(state="normal"); app.txt_dev.delete("1.0", "end")
    app.txt_dev.insert("1.0", "A\nB"); app._dev_snapshot()
    app.txt_dev.delete("1.0", "end"); app.txt_dev.insert("1.0", "A\nC"); app._dev_snapshot()
    mark("snapshots %s" % sorted(os.listdir(app._snap_dir()))[-2:])
    app._dev_diff_snapshots(); app.update(); mark("snapshot diff ok")
    for w in app.winfo_children():
        if isinstance(w, G.tk.Toplevel):
            w.destroy()

    z = os.path.join(td, "d.zip")
    G.filedialog.asksaveasfilename = lambda **k: z
    app._export_diag(); mark("diag %s" % os.path.isfile(z))

    app._dev_deploy_dialog(); app.update(); mark("deploy dialog ok")
    for w in app.winfo_children():
        if isinstance(w, G.tk.Toplevel):
            w.destroy()
    app.destroy(); shutil.rmtree(td, ignore_errors=True)
    mark("done")
except Exception:
    mark("EXC\n" + traceback.format_exc())
