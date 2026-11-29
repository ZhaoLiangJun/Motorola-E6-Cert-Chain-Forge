# -*- coding: utf-8 -*-
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

cap = {}
class FakeT:
    def __init__(self, *a, **k): pass
    def login(self): return True
    def run_script(self, script, wait=4.0):
        cap["s"] = script
        return ("echo E6POLY_BEGIN\r\ncat /x/_certmgt_domain.txt\r\n"
                "domain: E6TEST\r\nrootcert: AAAA\r\ny\r\nE6POLY_END\r\n")
    def close(self): pass

G.DevTelnet = FakeT
G.messagebox.showinfo = lambda *a, **k: None
app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.withdraw()
app._policy_dev("pull")
for _ in range(60): app.update(); time.sleep(0.03)
print("SCRIPT:", repr(cap.get("s") )[:200])
print("BOX:", repr(app.txt_policy.get("1.0", "end"))[:300])
print("LOG tail:", app.txt_log.get("1.0", "end")[-600:])
app.destroy()
