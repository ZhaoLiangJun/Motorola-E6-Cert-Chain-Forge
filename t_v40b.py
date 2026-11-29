# -*- coding: utf-8 -*-
"""v4.0b 冒烟：④ 回读校验、⑤ 推送预检（用假 telnet）。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

cap = {}


class FakeT:
    def __init__(self, *a, **k):
        pass

    def login(self):
        return True

    def run(self, line, wait=2):
        return "OK\n"

    def run_script(self, script, wait=4.0):
        cap.setdefault("scripts", []).append(script)
        if "__M_SysRegistry__" in script:
            uid = "E6TEST-APP"
            return ("__M_SysRegistry__\r\n<App id=\"%s\">\r\n { UUID: %s }\r\n__E_SysRegistry__\r\n"
                    "__M_SysMenuTree__\r\nUUID=%s\r\n__E_SysMenuTree__\r\n"
                    "__M_SysMime__\r\n%s\r\n__E_SysMime__\r\n" % (uid, uid, uid, uid))
        return ("---SPACE---\r\n/dev 40%% free\r\n---PERM---\r\nFILE_WITABLE\r\nFILE_WRITABLE\r\n"
                "---AM---\r\n1234\r\n---DOM---\r\n1\r\n---BAK---\r\n3\r\nPRECHECK_DONE\r\n")

    def close(self):
        pass


G.DevTelnet = FakeT
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

app = G.App(); app.update(); app.withdraw()
app.var_reg_id.set("E6TEST-APP")
app._reg_bundle = {}
app._reg_build()
app._reg_verify_device()
for _ in range(60):
    app.update(); time.sleep(0.1)
txt = app.txt_log.get("1.0", "end")
assert "回读校验" in txt and "SysMenuTree" in txt, txt[-500:]
print("[OK] ④ 回读校验跑通")

app._load_chain_dir(fg.list_chains()[0]["dir"]); app.update()
# 填策略正文，让 precheck 有内容
app.txt_policy.configure(state="normal")
app.txt_policy.delete("1.0", "end")
app.txt_policy.insert("1.0", "domain: 162\nrootcert: AAAA\n")
app._policy_dev("precheck")
for _ in range(60):
    app.update(); time.sleep(0.1)
txt = app.txt_log.get("1.0", "end")
assert "推送前预检" in txt, txt[-400:]
print("[OK] ⑤ 推送前预检跑通")
print("ALL OK")
