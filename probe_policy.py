# -*- coding: utf-8 -*-
"""连上真机，确认策略文件真实路径与可写性。"""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
try:
    t.login()
    for cmd in [
        "uname -a",
        "echo DIR=$DOMAIN_POLICY_DIR LOCAL=$EZX_LOCAL_APP_WRITE_PATH",
        "ls -l /ezxlocal/download/appwrite/cmsec/ 2>&1 | head -20",
        "ls -l /ezx_user/download/appwrite/cmsec/ 2>&1 | head -20",
        "ls -l /usr/securesetup/ 2>&1 | head -20",
        "ls -l /usr/securesetup/.policy/ 2>&1 | head -20",
        "mount | head -20",
    ]:
        out = t.run(cmd + "; echo E6_RC=$?", 6.0)
        print("\n### " + cmd)
        print("\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip())[:1800])
finally:
    t.close()
