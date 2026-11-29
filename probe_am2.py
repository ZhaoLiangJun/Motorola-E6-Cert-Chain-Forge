# -*- coding: utf-8 -*-
"""测试 am 重启：kill 后是否被父进程拉回，否则手动拉起。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
def run(cmd, wait=7.0):
    out = t.run(cmd + "; echo E6_RC=$?", wait)
    print("\n### " + cmd)
    print("\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip())[:1500])

try:
    t.login()
    run("pidof am; ps | grep '/usr/SYSqtapp/am/am' | grep -v grep")
    run("killall am 2>/dev/null; sleep 3; echo AFTER-KILL; ps | grep '/usr/SYSqtapp/am/am' | grep -v grep; pidof am")
    run("sleep 3; echo LATER; pidof am")
finally:
    t.close()
