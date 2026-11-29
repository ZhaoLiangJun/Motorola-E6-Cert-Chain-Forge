# -*- coding: utf-8 -*-
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
t.login()
print("=== tools ===")
print(t.run("ls /bin /usr/bin /sbin 2>/dev/null | grep -E '^(base64|md5sum|tar|find|dd|sed|awk)$'", 4))
print("=== desktop in QTDownLoad ===")
print(t.run("find /mmc/mmca1/.system/QTDownLoad -name '*.desktop' 2>/dev/null", 15))
print("=== desktop in appwrite ===")
print(t.run("find /ezxlocal/download/appwrite -name '*.desktop' 2>/dev/null", 10))
print("=== sample desktop ===")
print(t.run("cat /mmc/mmca1/.system/QTDownLoad/MCleaner/MCleaner.desktop 2>/dev/null", 3))
print("=== dir listing ===")
print(t.run("ls -l /mmc/mmca1/.system/QTDownLoad/MCleaner", 3))
t.close()
