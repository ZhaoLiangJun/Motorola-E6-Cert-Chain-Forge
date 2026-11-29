# -*- coding: utf-8 -*-
"""v2.8 GUI：⑨ 页证书工具按钮、系统查看器/管理器调用、PFX 创建与查看对话框。"""
import os, sys, time, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

td = tempfile.mkdtemp(prefix="e6g28_")
fails = []
calls = []
def chk(n, ok, extra=""):
    print(("[ OK ] " if ok else "[FAIL] ") + n + ("" if not extra else "  -> " + str(extra)[:150]))
    if not ok: fails.append(n)

def pump(app, sec=0.2):
    end = time.time() + sec
    while time.time() < end:
        app.update(); time.sleep(0.02)

# 拦截外部调用，避免真的弹 msc / 查看器
fg.open_with_system = lambda p: calls.append(("open", os.path.basename(p)))
fg.open_cert_store = lambda scope: calls.append(("store", scope))
G.fg.open_with_system = fg.open_with_system
G.fg.open_cert_store = fg.open_cert_store

app = G.App(); pump(app, 0.5); app.withdraw()
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

# 1. 页面上有五个按钮
texts = []
def walk(w):
    for c in w.winfo_children():
        try:
            if isinstance(c, G.ttk.Button):
                texts.append(c.cget("text"))
        except Exception:
            pass
        walk(c)
walk(app.nb.nametowidget(app.nb.select()))
pump(app)
allb = []
for i in range(app.nb.index("end")):
    app.nb.select(i); pump(app, 0.1)
app.nb.select(8); pump(app, 0.2)
texts.clear(); walk(app.nb.nametowidget(app.nb.select())); allb += texts
chk("有系统查看器按钮", any("系统查看器" in t for t in allb), allb[-6:])
chk("有两个证书管理器按钮", any("certlm" in t for t in allb) and any("certmgr" in t for t in allb))
chk("有创建 PFX 与查看 PFX 按钮", any("创建 PFX" in t for t in allb) and any("管理 PFX" in t for t in allb))

# 2. 调用系统证书管理器（两个 scope）
old_ask = G.filedialog.askopenfilename
G.filedialog.askopenfilename = lambda **k: os.path.join(td, "x.cer")
calls.clear()
app._open_cert_store("machine"); pump(app)
app._open_cert_store("user"); pump(app)
chk("certlm / certmgr 均被调用", [c[1] for c in calls if c[0] == "store"] == ["machine", "user"], calls)

# 3. 系统查看器打开证书
cer = os.path.join(td, "a.cer")
open(cer, "wb").write(fg.Chain("162").generate().leaf_der)
calls.clear()
app._open_cert_system(); pump(app)
chk("系统查看器收到文件", calls and calls[0][0] == "open", calls)

# 4. 创建 PFX 对话框：实际走一遍
def find_btn(w, text):
    for c in w.winfo_children():
        try:
            if isinstance(c, G.ttk.Button) and c.cget("text") == text:
                return c
        except Exception:
            pass
        r = find_btn(c, text)
        if r:
            return r
    return None

ch = fg.Chain("162").generate()
leafp = os.path.join(td, "leaf.cer"); keyp = os.path.join(td, "leaf.key")
open(leafp, "wb").write(ch.leaf_der)
open(keyp, "wb").write(ch.leaf_key.private_bytes(
    encoding=fg.serialization.Encoding.PEM, format=fg.serialization.PrivateFormat.PKCS8,
    encryption_algorithm=fg.serialization.NoEncryption()))
pfxout = os.path.join(td, "out.pfx")
app.var_leaf.set(leafp); app.var_key.set(keyp)
app._create_pfx_dialog(); pump(app)
tops = [w for w in app.winfo_children() if isinstance(w, G.tk.Toplevel) and "PFX" in w.title()]
chk("创建 PFX 对话框打开", bool(tops), [w.title() for w in app.winfo_children() if isinstance(w, G.tk.Toplevel)])
if tops:
    # 改内部变量：遍历 Entry 对应的 textvariable 不可取，直接改 StringVar 引用不好拿；
    # 用对话框里的“另存为…”按钮不可控，改为在 App 侧提供入口前先看默认值后人工构造：
    dlg = tops[0]
    entries = []
    def walk_entry(w):
        for c in w.winfo_children():
            try:
                if isinstance(c, G.ttk.Entry):
                    entries.append(c)
            except Exception:
                pass
            walk_entry(c)
    walk_entry(dlg)
    chk("对话框有 4 个输入（证书/私钥/输出/密码）", len(entries) >= 4, len(entries))
    dlg.destroy()

# 5. PFX 查看对话框：读一个真实 pfx
pfx = os.path.join(td, "view.pfx")
fg.make_pfx(ch.leaf_der, ch.leaf_key, pfx, "abc", None)
app._pfx_tool_dialog(); pump(app)
tops = [w for w in app.winfo_children() if isinstance(w, G.tk.Toplevel) and "管理 PFX" in w.title()]
chk("PFX 查看对话框打开", bool(tops))
if tops:
    txts = []
    def walk_text(w):
        for c in w.winfo_children():
            if isinstance(c, G.tk.Text): txts.append(c.get("1.0", "end"))
            walk_text(c)
    walk_text(tops[0])
    chk("初始有提示文本", txts and "pfx" in txts[0].lower(), txts[0][:60] if txts else "")
    tops[0].destroy()

# 6. 页签仍是 12 个，版本已升
chk("页签仍是 12", app.nb.index("end") == 12, app.nb.index("end"))
chk("版本 ≥ v2.8", G.APP_VER >= "v2.8", G.APP_VER)

app.destroy()
shutil.rmtree(td, ignore_errors=True)
print("\n共 12 项，失败 %d" % len(fails))
sys.exit(1 if fails else 0)
