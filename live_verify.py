# -*- coding: utf-8 -*-
"""真机：一键效验（读回可写/只读两条路径，与当前链域根比对）。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.withdraw()
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None
app.var_dev_host.set("192.168.16.2"); app.var_dev_port.set("23")
app.var_dev_user.set("root"); app.var_dev_pwd.set("")
app._clear_log()
app._policy_dev("verify")
end = time.time() + 30
while time.time() < end:
    app.update(); time.sleep(0.03)
print(app.txt_log.get("1.0", "end"))
app.destroy()
