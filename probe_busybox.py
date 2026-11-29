# -*- coding: utf-8 -*-
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
print("busybox:", repr(t.run("busybox 2>&1 | sed -n 1,3p", 3)))
print("list base64/uu/nc:", repr(t.run("busybox --list 2>&1 | grep -E 'base64|uuencode|uudecode|nc|wget|ftp|hexdump|md5|sha1|xxd|split' ", 4)))
print("base64 applet:", repr(t.run("busybox base64 --help 2>&1 | sed -n 1,2p", 3)))
print("ls -l /bin/cat:", repr(t.run("ls -l /bin/cat /bin/tar /bin/ash 2>&1", 3)))
t.close()
