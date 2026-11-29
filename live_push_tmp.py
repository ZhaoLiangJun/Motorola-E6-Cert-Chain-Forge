# -*- coding: utf-8 -*-
"""真机：把当前链的域根推到临时路径，再效验，看是否一致。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G
import e6forge as fg

app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.withdraw()
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None
ch = app.chain
print("chain dom =", ch.dom)
print("chain root sha1 =", fg.cert_brief(ch.root_der)["sha1"], len(ch.root_der))
app.var_pol_dst.set("/tmp/e6verify/_certmgt_domain.txt")
app.txt_policy.delete("1.0", "end")
app._make_policy()
print("policy head:", app.txt_policy.get("1.0", "end")[:80].replace("\n", "|"))
app._clear_log()
app._policy_dev("push")
end = time.time() + 40
while time.time() < end:
    app.update(); time.sleep(0.03)
print(app.txt_log.get("1.0", "end"))
app.destroy()
