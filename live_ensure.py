# -*- coding: utf-8 -*-
"""真机验证：目标路径不存在时自动建目录+文件+0777，并能推送；用完清理临时目录。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.withdraw()
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

DST = "/tmp/e6probe/sub/_certmgt_domain.txt"
app.var_dev_host.set("192.168.16.2")
app.var_dev_port.set("23")
app.var_dev_user.set("root")
app.var_dev_pwd.set("")
app.var_pol_dst.set(DST)
app._clear_log()
app.txt_policy.delete("1.0", "end")
app.txt_policy.insert("1.0", "domain: E6PROBE\ntype: 0\nallowinstall: 1\n")

def pump(sec):
    end = time.time() + sec
    while time.time() < end:
        app.update(); time.sleep(0.03)

app._policy_dev("ensure"); pump(9)
app._policy_dev("push"); pump(12)
print(app.txt_log.get("1.0", "end"))

t = G.DevTelnet("192.168.16.2", 23, "root", "")
try:
    t.login()
    out = t.run("ls -ld /tmp/e6probe /tmp/e6probe/sub /tmp/e6probe/sub/_certmgt_domain.txt; "
                "wc -c /tmp/e6probe/sub/_certmgt_domain.txt; cat /tmp/e6probe/sub/_certmgt_domain.txt", 6.0)
    print("==== 设备 ====")
    print("\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip()))
finally:
    t.close()
time.sleep(1)
t = G.DevTelnet("192.168.16.2", 23, "root", "")
try:
    t.login()
    print("CLEAN:", t.run("rm -rf /tmp/e6probe && echo CLEAN_OK; ls /tmp | grep -c e6probe", 5.0))
finally:
    t.close()
app.destroy()
