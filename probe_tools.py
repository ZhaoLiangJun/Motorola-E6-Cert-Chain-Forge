# -*- coding: utf-8 -*-
"""探测设备上有哪些可用的传输/下载工具（wget/curl/ftp/httpd/tar/gzip…）。"""
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()

cmds = [
    "ls /usr/bin", "ls /bin | sed -n '1,60p'",
    "ls -l /usr/bin/wget /bin/wget /usr/sbin/wget 2>&1",
    "find / -maxdepth 4 -name 'wget*' 2>/dev/null",
    "find / -maxdepth 4 -name 'curl*' 2>/dev/null",
    "find / -maxdepth 4 -name '*ftp*' 2>/dev/null",
    "find / -maxdepth 4 -name 'httpd*' 2>/dev/null",
    "find / -maxdepth 4 -name 'nc' 2>/dev/null",
    "find / -maxdepth 4 -name '*busybox*' 2>/dev/null",
    "cat /proc/net/dev | sed -n '1,12p'",
]
for c in cmds:
    out = t.run(c, 3.0).replace("\r", "")
    print("=== %s" % c)
    print(out.strip()[:1200])
    print()
t.close()
