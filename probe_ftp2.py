# -*- coding: utf-8 -*-
"""查 root 家目录 / 挂载可写性，判断 FTP 与 USB 大容量通道哪个能用。"""
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()

def show(c, sec=2.5):
    print("=== %s" % c)
    print(t.run(c, sec).replace("\r", "").strip()[:800])
    print()

show("cat /etc/passwd | sed -n '1,12p'", 2)
show("ls -ld /root /home /home/root 2>&1", 2)
show("mount | sed -n '1,20p'", 2.5)
show("ls -ld / /ezxlocal /mmc/mmca1 2>&1", 2)
show("cat /etc/pure-ftpd.conf 2>/dev/null | grep -v '^#' | sed -n '1,40p'", 2.5)
show("mkdir -p /root 2>&1; ls -ld /root", 2)
t.close()
