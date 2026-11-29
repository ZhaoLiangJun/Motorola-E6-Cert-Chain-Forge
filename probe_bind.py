# -*- coding: utf-8 -*-
"""在真机上试 mount --bind 单文件替换 _certmgt_domain.txt，验证可行后立即 umount 复原。"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
def run(cmd, wait=6.0):
    out = t.run(cmd + "; echo E6_RC=$?", wait)
    body = "\n".join(x.strip() for x in out.replace("\r", "").split("\n") if x.strip())
    print("\n### " + cmd + "\n" + body[:2000])
    return out

try:
    t.login()
    run("head -c 300 /usr/securesetup/.policy/_certmgt_domain.txt")
    run("ps | grep -i -E 'am|ezx' | head -20", 5.0)
    run("ls -l /etc/init.d/ 2>&1 | head -30")
    # 试单文件 bind
    run("mkdir -p /ezxlocal/download/appwrite/cmsec")
    run("cp -f /usr/securesetup/.policy/_certmgt_domain.txt /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt; ls -l /ezxlocal/download/appwrite/cmsec/")
    run("mount --bind /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt /usr/securesetup/.policy/_certmgt_domain.txt; echo BIND=$?")
    run("mount | grep policy")
    run("ls -l /usr/securesetup/.policy/_certmgt_domain.txt")
    # 写测试：改一个字节再改回
    run("printf 'X' >> /usr/securesetup/.policy/_certmgt_domain.txt; tail -c 20 /usr/securesetup/.policy/_certmgt_domain.txt; wc -c /usr/securesetup/.policy/_certmgt_domain.txt")
    # 复原
    run("umount /usr/securesetup/.policy/_certmgt_domain.txt; echo UM=$?")
    run("wc -c /usr/securesetup/.policy/_certmgt_domain.txt; mount | grep -c policy")
finally:
    t.close()
