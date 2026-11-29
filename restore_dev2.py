# -*- coding: utf-8 -*-
"""解除 bind，并用出厂原件把 ezxlocal 副本恢复成 2497 B 原始内容。"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
def run(cmd, wait=6.0):
    out = t.run(cmd + "; echo E6_RC=$?", wait)
    print("\n### " + cmd)
    print("\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip())[:1200])
    return out

try:
    t.login()
    run("umount /usr/securesetup/.policy/_certmgt_domain.txt; echo UM=$?; mount | grep -c _certmgt")
    run("wc -c /usr/securesetup/.policy/_certmgt_domain.txt")
    run("cp -f /usr/securesetup/.policy/_certmgt_domain.txt /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt && echo RESTORED")
    run("md5sum /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt /usr/securesetup/.policy/_certmgt_domain.txt; "
        "wc -c /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt; tail -c 12 /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt")
    run("pidof am")
finally:
    t.close()
