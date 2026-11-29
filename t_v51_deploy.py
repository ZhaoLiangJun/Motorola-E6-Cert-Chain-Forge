# -*- coding: utf-8 -*-
"""验证「⓪ 一键部署」脚本拼装正确、且四个 %s 占位都落在预期位置。"""
import sys, time
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import E6CertChainForge as G

captured = {}


class Fake:
    def __init__(self):
        pass

    def run_script(self, script, wait=8.0):
        captured["script"] = script
        return "DOMAINS=2\r\nBIND_OK\r\nNEW_PID=1234\r\n/certs on /usr/securesetup/.policy/_certmgt_domain.txt\r\nDEPLOY_OK\r\n"

    def close(self):
        pass


G.dev_open = lambda *a, **k: Fake()
G.messagebox.showwarning = lambda *a, **k: None
G.messagebox.showinfo = lambda *a, **k: None

app = G.App()
app.update()
app.var_pol_dst.set("/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt")
app.var_pol_ro.set("/usr/securesetup/.policy/_certmgt_domain.txt")
app.txt_policy.delete("1.0", "end")
app.txt_policy.insert("1.0", "domain: DOMAIN.162-1\ntype: 0\nrootcert: AAAA\nallowinstall: 1\n")
app._policy_dev("deploy")
for _ in range(60):
    app.update()
    if not getattr(app, "_pol_busy", False) and "script" in captured:
        break
    time.sleep(0.1)
s = captured.get("script", "")
print("=== 脚本 ===")
print(s.replace("\r", ""))
ok = True
for must in ("cat > /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt <<'E6EOF'",
             "mount --bind /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt /usr/securesetup/.policy/_certmgt_domain.txt",
             "pidof am", "echo DEPLOY_OK"):
    if must not in s:
        ok = False
        print("缺:", must[:60])
print("SCRIPT_OK" if ok else "SCRIPT_BAD")
app.destroy()
