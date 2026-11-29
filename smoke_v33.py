# -*- coding: utf-8 -*-
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

app = G.App()
for _ in range(30):
    app.update(); time.sleep(0.03)
print("tabs:", [app.nb.tab(i, "text") for i in range(len(app.nb.tabs()))])
try:
    app._use_chain_root()
    print("vroot:", app.var_vroot.get(), "exists:", os.path.isfile(app.var_vroot.get()))
except Exception as e:
    print("use_chain_root ERR", type(e).__name__, e)
print("reg uid/gid:", app.var_reg_uid.get(), app.var_reg_gid.get())
print("nd uid/gid:", app.nd_vars["UserID"].get(), app.nd_vars["GroupID"].get())
print("badge:", app.lbl_active.cget("text")[:80])
app.destroy()
