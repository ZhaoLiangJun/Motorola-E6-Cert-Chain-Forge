# -*- coding: utf-8 -*-
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet
D = "/mmc/mmca1/.system/QTDownLoad/MCleaner/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
print("cat -v 支持：", repr(t.run("cat -v %s 2>&1 | dd bs=1 count=48 2>/dev/null; echo" % D, 3)))
print("tr 支持：", repr(t.run("tr --help 2>&1 | sed -n 1p", 2)))
print("od 支持：", repr(t.run("od -h %s 2>&1 | sed -n 1p" % D, 2)))
print("help cat：", repr(t.run("cat --help 2>&1 | sed -n 1,3p", 2)))
t.close()
