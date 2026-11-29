# -*- coding: utf-8 -*-
"""探测 FTP / USB 大容量 通道。"""
import sys, time
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()

def show(c, sec=2.5):
    print("=== %s" % c)
    print(t.run(c, sec).replace("\r", "").strip()[:900])
    print()

show("ps | sed -n '1,40p'", 3)
show("cat /etc/inetd.conf 2>/dev/null", 2)
show("cat /proc/net/tcp | sed -n '1,20p'", 2)
show("cat /usr/bin/usb_mstorage_on.sh", 2)
show("cat /usr/bin/usb_mstorage_off.sh", 2)
show("ls -l /mmc/mmca1/GCC 2>&1", 2)
show("ls -l /usr/sbin/in.ftpd /usr/bin/obexftpd", 2)
t.close()
