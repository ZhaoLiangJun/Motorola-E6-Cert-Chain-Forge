# -*- coding: utf-8 -*-
"""探测真机：已装应用目录、desktop 分布、可用工具。"""
import sys, time
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
t.login()
print("=== which ===")
print(t.run("which base64 md5sum tar find ls cat", 3))
print("=== /usr/SYSqtapp ===")
print(t.run("ls -1 /usr/SYSqtapp", 3))
print("=== QTDownLoad ===")
print(t.run("ls -1 /mmc/mmca1/.system/QTDownLoad 2>/dev/null", 3))
print("=== appwrite ===")
print(t.run("ls -1 /ezxlocal/download/appwrite 2>/dev/null", 3))
print("=== desktop 前 40 个 ===")
print(t.run("find /mmc /ezxlocal /usr/SYSqtapp -name '*.desktop' 2>/dev/null | head -40", 12))
t.close()
