# -*- coding: utf-8 -*-
import sys, time
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet
D = "/mmc/mmca1/.system/QTDownLoad/MCleaner/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
tag = "E6D%06d" % (int(time.time()) % 10 ** 6)
t.run("T=%s" % tag, 1.0)
t.send("dd if=%s bs=4096 skip=0 count=1 2>/dev/null | sed -n 'l'; printf \"$T\"\r\n" % D)
buf = bytearray(); end = time.time() + 40; idle = 0
while time.time() < end:
    try:
        ch = t.s.recv(65536)
    except Exception:
        ch = b""
    if ch:
        buf += ch; idle = 0
    else:
        idle += 0.3
        if idle > 1.2 and tag.encode() in buf:
            break
raw = bytes(buf)
print("raw 开头：", raw[:80])
print("raw 结尾：", raw[-60:])
idx = raw.rfind(tag.encode())
seg = raw[:idx]
print("seg 结尾：", seg[-40:])
t.close()
