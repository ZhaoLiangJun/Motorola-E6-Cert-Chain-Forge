# -*- coding: utf-8 -*-
"""只测 push：内容 = 设备现有原文（不改变设备行为），验证日志与结果。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.withdraw()
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

def pump(sec):
    end = time.time() + sec
    while time.time() < end:
        app.update(); time.sleep(0.03)

app._clear_log()
app._policy_dev("pull"); pump(10)
print("PULL 完成，字符数 =", len(app.txt_policy.get("1.0", "end").strip()))
app._policy_dev("push"); pump(16)
print("==== 日志 ====")
print(app.txt_log.get("1.0", "end"))

t = G.DevTelnet("192.168.16.2", 23, "root", "")
try:
    t.login()
    out = t.run("md5sum /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt; "
                "wc -c /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt; "
                "ls /ezxlocal/download/appwrite/cmsec/", 6.0)
    print("==== 设备 ====")
    print("\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip()))
finally:
    t.close()
app.destroy()
