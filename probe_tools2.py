# -*- coding: utf-8 -*-
"""列全设备上的工具，寻找可能的传输/下载手段。"""
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()

def show(c, sec=2.5):
    print("=== %s" % c)
    print(t.run(c, sec).replace("\r", "").strip()[:1500])
    print()

show("ls /usr/sbin", 2)
show("ls -l /usr/bin/grab /usr/bin/install /usr/sbin/in.ftpd /usr/bin/obexftpd 2>&1", 2)
show("grab 2>&1 | sed -n '1,10p'", 2)
show("find /usr /bin /sbin -maxdepth 2 -type f \\( -name '*zmodem*' -o -name 'rz' -o -name 'sz' -o -name 'lrz' -o -name 'lsz' -o -name 'tftp*' -o -name 'ftp' \\) 2>/dev/null", 3)
show("ls /ezxlocal/download 2>&1", 2)
show("ls /mmc/mmca1 | sed -n '1,40p'", 2)
t.close()
