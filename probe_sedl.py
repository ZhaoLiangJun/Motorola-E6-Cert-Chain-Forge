# -*- coding: utf-8 -*-
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
print("sed l:", repr(t.run("sed -n 'l' /tmp/t.bin 2>&1 | dd bs=1 count=120 2>/dev/null; echo END", 3)))
print("tab 测试:", repr(t.run("printf 'A\\011B\\011C\\012' > /tmp/tab.txt; cat /tmp/tab.txt | sed -n 'l'", 2)))
print("sed ver:", repr(t.run("sed --help 2>&1 | sed -n 1,2p", 2)))
t.close()
