# -*- coding: utf-8 -*-
"""真机复原：确认重启后的状态，把 ezxlocal 的可写副本恢复成与出厂完全一致的字节。"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
def run(cmd, wait=6.0):
    out = t.run(cmd + "; echo E6_RC=$?", wait)
    print("\n### " + cmd)
    print("\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip())[:1500])
    return out

try:
    t.login()
    run("uptime; cat /proc/uptime")
    run("md5sum /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt /usr/securesetup/.policy/_certmgt_domain.txt 2>&1")
    run("mount | grep -c _certmgt")
    run("pidof am")
    # 恢复：用出厂原件覆盖可写副本
    run("cp -f /usr/securesetup/.policy/_certmgt_domain.txt /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt; "
        "md5sum /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt /usr/securesetup/.policy/_certmgt_domain.txt; "
        "wc -c /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt")
    run("ls -l /ezxlocal/download/appwrite/cmsec/")
finally:
    t.close()
