# -*- coding: utf-8 -*-
"""校验 ⑦ 页各动作生成的脚本：路径不存在时先建目录+文件并 chmod 777，且格式化后不留 %s。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

SCRIPTS = []

class FakeT:
    def __init__(self, *a, **k): pass
    def login(self): return True
    def run_script(self, script, wait=4.0):
        SCRIPTS.append(script)
        return "ENSURE_OK\r\nFILE_CREATED\r\nPUSH_OK\r\nBIND_OK\r\nE6POLY_BEGIN\r\nx\r\nE6POLY_END\r\nNEW_PID=1 2\r\nUM_OK\r\n"
    def close(self): pass

G.dev_open = lambda *a, **k: FakeT()
G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None

app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.withdraw()
app.txt_policy.insert("1.0", "domain: TEST\ntype: 0\nallowinstall: 1\n")

fails = []
for act in ("ensure", "backup", "push", "pull", "bind", "status", "unbind", "am"):
    SCRIPTS.clear()
    app._policy_dev(act)
    end = time.time() + 2.5
    while time.time() < end:
        app.update(); time.sleep(0.03)
    if not SCRIPTS:
        fails.append((act, "无脚本"))
        continue
    s = SCRIPTS[0]
    print("== %s ==" % act)
    print(s.replace("\r", "")[:400].replace("\n", " | "))
    need = act in ("ensure", "backup", "push", "pull", "bind")
    if need:
        for token in ("mkdir -p $D", "chmod 777", "FILE_EXIST"):
            if token not in s:
                fails.append((act, "缺 " + token))
    if "%s" in s:
        fails.append((act, "遗留 %s 占位"))

print("FAILS:", fails)
app.destroy()
