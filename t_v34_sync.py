# -*- coding: utf-8 -*-
"""v3.4 同步逻辑冒烟测试：选 mpkg → ③/④ 自动填；清空 → 回默认。"""
import os, sys, time
import E6CertChainForge as G

sys.stdout.reconfigure(encoding="utf-8")

app = G.App()
app.withdraw()


def pump(n=1.0):
    end = time.time() + n
    while time.time() < end:
        app.update()
        time.sleep(0.02)


pump(0.6)
ok, bad = 0, 0


def chk(name, cond, extra=""):
    global ok, bad
    if cond:
        ok += 1
    else:
        bad += 1
        print("FAIL", name, extra)


pkg = os.path.abspath("output_demo/Signed_Mscreen_E6_1.2_repacked.mpkg")
chk("样例 mpkg 存在", os.path.isfile(pkg), pkg)

app.var_input.set(pkg)
pump(1.2)
chk("③ Name 已填", bool(app.nd_vars["Name"].get().strip()), app.nd_vars["Name"].get())
chk("③ Exec 已填", bool(app.nd_vars["Exec"].get().strip()), app.nd_vars["Exec"].get())
chk("③ AppID 已填", bool(app.nd_vars["AppID"].get().strip()), app.nd_vars["AppID"].get())
chk("④ Name 同步", app.var_reg_name.get() == app.nd_vars["Name"].get(),
    "%r vs %r" % (app.var_reg_name.get(), app.nd_vars["Name"].get()))
chk("④ Exec 同步", app.var_reg_exec.get() == app.nd_vars["Exec"].get())
chk("④ AppID 同步", app.var_reg_id.get() == app.nd_vars["AppID"].get())
chk("④ UID 默认 root", app.var_reg_uid.get() == "root", app.var_reg_uid.get())

app.var_input.set("")
pump(1.0)
chk("清空后回默认", app.var_reg_name.get() == app.ND_DEFAULTS["Name"],
    app.var_reg_name.get())

app.destroy()
print("共 %d 项，失败 %d" % (ok + bad, bad))
sys.exit(1 if bad else 0)
