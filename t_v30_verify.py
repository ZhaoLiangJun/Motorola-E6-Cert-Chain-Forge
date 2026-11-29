# -*- coding: utf-8 -*-
"""⑦ 页效验：读回策略里的 DOMAIN.<域>-1 与当前链域根比对（一致 / 不一致 / 缺段）。"""
import base64, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G
import e6forge as fg

APP = None
CASE = {"mode": "same"}

def make_policy(root_der):
    return ("domain: MotorolaE2E\ntype: 0\nrootcert: MIIDRzCCAi+gAwIBAgIRANrL\nallowinstall: 1\n"
            "domain: DOMAIN.%s-1\ntype: 0\nrootcert: %s\nallowinstall: 1\n"
            % (APP.chain.dom, base64.b64encode(root_der).decode()))

class FakeT:
    def __init__(self, *a, **k): pass
    def login(self): return True
    def run_script(self, script, wait=4.0):
        if CASE["mode"] == "same":
            body = make_policy(APP.chain.root_der)
        elif CASE["mode"] == "other":
            body = make_policy(fg.official_root_der())
        elif CASE["mode"] == "empty":
            body = "domain: MotorolaE2E\ntype: 0\nrootcert: AA\nallowinstall: 1\n"
        return ("ENSURE_OK\r\nFILE_EXIST\r\nPUSH_OK\r\nE6POLY_BEGIN\r\n" + body +
                "\r\nE6POLY_END\r\n")
    def close(self): pass

G.dev_open = lambda *a, **k: FakeT()
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

APP = G.App()
for _ in range(20): APP.update(); time.sleep(0.03)
APP.withdraw()
APP.var_pol_dst.set("/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt")

def run(action, mode):
    CASE["mode"] = mode
    APP._clear_log()
    APP._policy_dev(action)
    end = time.time() + 3.5
    while time.time() < end:
        APP.update(); time.sleep(0.03)
    return APP.txt_log.get("1.0", "end")

fails = []
def chk(name, cond, extra=""):
    print(("[OK] " if cond else "[FAIL] ") + name + ("  " + extra if extra else ""))
    if not cond:
        fails.append(name)

log = run("verify", "same")
chk("效验一致：逐字节一致", "逐字节一致" in log)
chk("效验一致：SHA1 两行都在", log.count("SHA1") >= 2)
chk("效验一致：状态=效验通过", "效验通过 成功" in log or "效验通过" in log)

log = run("verify", "other")
chk("效验不一致：提示重新推送", "不一致" in log)
chk("效验不一致：不再说一致", "逐字节一致" not in log)

log = run("verify", "empty")
chk("缺段：报没有该段", "没有 DOMAIN." in log or "策略里没有" in log)

log = run("push", "same")
chk("推送后自动效验", "效验：设备上的中间证书" in log)
chk("推送后效验通过", "效验通过" in log)

print("共 7 项，失败 %d" % len(fails))
APP.destroy()
sys.exit(1 if fails else 0)
