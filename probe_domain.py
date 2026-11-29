# -*- coding: utf-8 -*-
"""取设备上官方策略文件与用户推送的文件，比较真实格式。"""
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()

def cat(p, lines=40):
    out = t.run("cat %s 2>&1 | sed -n '1,%dp'" % (p, lines), 3.0).replace("\r", "")
    print("=== %s" % p)
    print(out.strip()[:2500])
    print()

for p in ("/usr/securesetup/.policy/_certmgt_domain.txt",
          "/usr/securesetup/.policy/._policy.txt",
          "/usr/securesetup/.policy/._hmac.txt",
          "/usr/securesetup/.policy/.timestamp",
          "/ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt"):
    cat(p)

print("=== 目录清单 ===")
print(t.run("ls -l /usr/securesetup/.policy/ /ezxlocal/download/appwrite/cmsec/ 2>&1", 3).replace("\r", ""))
print("=== 环境变量 ===")
print(t.run("env | grep -i -E 'EZX|POLICY|CM_SEC' 2>&1", 2).replace("\r", ""))
t.close()
