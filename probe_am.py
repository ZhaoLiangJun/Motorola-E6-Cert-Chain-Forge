# -*- coding: utf-8 -*-
"""找 am 进程与重启方式。"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
def run(cmd, wait=6.0):
    out = t.run(cmd + "; echo E6_RC=$?", wait)
    print("\n### " + cmd)
    print("\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip())[:2200])

try:
    t.login()
    run("ps aux 2>&1 | head -5")
    run("ps -ef | head -30", 5.0)
    run("ls -l /proc | grep -E '^d' | head -5")
    run("cat /proc/loadavg; ls /proc | grep -c '^[0-9]'")
    run("ls -l /usr/SYSqtapp/am 2>&1 | head -20")
    run("ls -l /usr/SYSqtapp/ 2>&1 | head -20")
    run("ls /proc/[0-9]*/cmdline 2>/dev/null | head -3")
finally:
    t.close()
