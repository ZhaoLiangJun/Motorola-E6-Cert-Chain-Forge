# -*- coding: utf-8 -*-
"""本地复现：用很长的策略正文走 pull → policy kind → 编辑框。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

LONG = ("domain: MotorolaE2E\ntype: 0\nrootcert: " + ("MIIDRzCCAi+gAwIBAgIRANrL" * 40) +
        "\nallowinstall: 1\ndomain: DOMAIN.162-1\ntype: 0\nrootcert: " +
        ("MIIDqzCCApOgAwIBAgICBqUw" * 30) + "\nallowinstall: 1\n")

class FakeT:
    def __init__(self, *a, **k): pass
    def login(self): return True
    def run_script(self, script, wait=4.0):
        return ("echo E6POLY_BEGIN\r\ncat /x/_certmgt_domain.txt\r\n" +
                LONG.replace("\n", "\r\n") + "\r\nE6POLY_END\r\n")
    def close(self): pass

G.DevTelnet = FakeT
G.messagebox.showinfo = lambda *a, **k: None
app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.withdraw()
app._policy_dev("pull")
end = time.time() + 3
while time.time() < end:
    app.update(); time.sleep(0.03)
txt = app.txt_policy.get("1.0", "end")
print("len =", len(txt.strip()))
print("head =", repr(txt[:60]))
print("log  =", app.txt_log.get("1.0", "end")[-400:])
app.destroy()
