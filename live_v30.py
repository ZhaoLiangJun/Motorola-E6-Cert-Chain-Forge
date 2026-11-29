# -*- coding: utf-8 -*-
"""真机联调：用程序自己的 ⑦ 页动作跑一遍（读回→推送→bind→重启 am→解除），内容保持原样。"""
import os, sys, time, hashlib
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

def dev_md5(path):
    t = G.DevTelnet("192.168.16.2", 23, "root", "")
    try:
        t.login()
        out = t.run("md5sum %s; wc -c %s" % (path, path), 5.0)
        return "\n".join(x.strip() for x in out.replace("\r", "").split("\n")
                         if x.strip() and "md5sum" not in x and "wc -c" not in x)
    finally:
        t.close()

print("BEFORE:", dev_md5("/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt"))

app._policy_dev("pull"); pump(6)
app._policy_dev("push"); pump(8)
app._policy_dev("bind"); pump(7)
print("BIND log:", app.txt_log.get("1.0", "end")[-1200:])
app._policy_dev("am"); pump(8)
app._policy_dev("status"); pump(7)
app._policy_dev("unbind"); pump(7)

print("AFTER:", dev_md5("/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt"))
print("==== 尾部日志 ====")
print(app.txt_log.get("1.0", "end")[-2200:])
app.destroy()
