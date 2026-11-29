# -*- coding: utf-8 -*-
"""① 设备时钟 ② 谁报“文档无效” ③ 有无命令行安装器 ④ am 是否重启过。"""
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()

def show(c, sec=3.0, n=1200):
    print("=== %s" % c)
    print(t.run(c, sec).replace("\r", "").strip()[:n])
    print()

show("date; cat /proc/uptime", 2)
show("pidof am; ls -l /proc/$(pidof am)/ 2>/dev/null | sed -n '1,3p'", 2.5)
show("ls /usr/SYSqtapp/am | sed -n '1,40p'", 2.5)
show("find /usr -maxdepth 3 -iname '*mpkg*' 2>/dev/null | sed -n '1,30p'", 3.5)
show("find /usr /ezxlocal -maxdepth 3 -iname '*install*' 2>/dev/null | sed -n '1,30p'", 4)
show("ls /usr/SYSqtapp | sed -n '1,40p'", 2.5)
show("grep -l '文档无效' /usr/SYSqtapp/am/* 2>/dev/null", 3)
t.close()
