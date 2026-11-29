# -*- coding: utf-8 -*-
"""kill am 后看是否被 windowsserver 拉回。"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
def run(cmd, wait=8.0):
    out = t.run(cmd + "; echo E6_RC=$?", wait)
    print("\n### " + cmd)
    print("\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip())[:1500])

try:
    t.login()
    run("for p in 99 114; do kill $p 2>/dev/null; done; sleep 4; echo AFTER; pidof am; ps | tail -8")
    run("sleep 4; pidof am")
finally:
    t.close()
