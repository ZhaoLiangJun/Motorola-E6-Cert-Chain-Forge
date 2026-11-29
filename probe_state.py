# -*- coding: utf-8 -*-
"""确认设备当前状态：时间 / am / 策略文件 / 挂载。"""
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
cmds = [
 ("时间/AM", "date; echo AM_PID=$(pidof am); uptime"),
 ("策略文件", "ls -l /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt /usr/securesetup/.policy/_certmgt_domain.txt 2>&1; grep -c domain: /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt"),
 ("挂载", "mount | grep -E '_certmgt|securesetup|passwd' 2>/dev/null; echo MNT_DONE"),
 ("hmac/时间戳", "ls -l /ezxlocal/download/appwrite/cmsec/ 2>&1"),
]
for name, c in cmds:
    print("\n=== %s ===" % name)
    print(t.run(c, 3.0).replace("\r", ""))
t.close()
