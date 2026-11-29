# -*- coding: utf-8 -*-
"""居中回归：主窗与所有弹窗都摆到屏幕正中。"""
import os, sys, tempfile, shutil, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G
import e6forge as fg

td = tempfile.mkdtemp(prefix="e6ctr_")
fg.CHAIN_STORE = os.path.join(td, "chains")
os.makedirs(fg.CHAIN_STORE, exist_ok=True)
G.CFG_PATH = os.path.join(td, "state.json")
G.EXT_CFG_PATH = os.path.join(td, "config.json")

fails = []
def chk(n, ok, extra=""):
    print(("[ OK ] " if ok else "[FAIL] ") + n + ("" if not extra else "  -> " + str(extra)[:120]))
    if not ok:
        fails.append(n)

app = G.App()
app.update(); app.update_idletasks(); time.sleep(0.15); app.update()

sw, sh = app.winfo_screenwidth(), app.winfo_screenheight()
geo = app.geometry()          # 形如 1196x959+362+32
pos = geo.split("+")
x, y = int(pos[1]), int(pos[2])
w, h = (int(v) for v in geo.split("+")[0].split("x"))
chk("主窗水平居中", abs(x - (sw - w) // 2) <= 6, (x, (sw - w) // 2))
chk("主窗垂直居中", abs(y - (sh - h) // 2) <= 40, (y, (sh - h) // 2))

def center_ok(win):
    win.update(); win.update_idletasks()
    time.sleep(0.1); win.update()
    g = win.geometry()
    if "+" not in g:
        return None
    p = g.split("+")
    x, y = int(p[1]), int(p[2])
    w, h = (int(v) for v in p[0].split("x"))
    return abs(x - (sw - w) // 2) <= 6 and abs(y - (sh - h) // 2) <= 40, (x, y, w, h)

app._manage_chains(); app.update()
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
chk("管理链弹窗已居中", bool(tops) and center_ok(tops[0]) and center_ok(tops[0])[0], tops and tops[0].geometry())
for w in tops:
    w.destroy()

app._import_chain_dialog(); app.update()
tops = [w for w in app.winfo_children() if w.winfo_class() == "Toplevel"]
chk("导入链弹窗已居中", bool(tops) and center_ok(tops[0])[0], tops and tops[0].geometry())
for w in tops:
    w.destroy()

chk("弹窗类是可居中的", center_ok.__name__ == "center_ok" and "CenterToplevel" in open(
    G.__file__, encoding="utf-8").read())

app.destroy()
shutil.rmtree(td, ignore_errors=True)
print("\n总计 5 项，失败 %d" % len(fails))
sys.exit(1 if fails else 0)
