# -*- coding: utf-8 -*-
import sys, time
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet
from probe_pull4 import un_l


def decode_line(ln):
    pass


D = "/mmc/mmca1/.system/QTDownLoad/MCleaner/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
S, T = "E6S777777", "E6T777777"
t.run("S=%s; T=%s" % (S, T), 1.0)
cmd = 'printf "$S"; dd if=%s bs=4096 skip=0 count=1 2>/dev/null | sed -n \'l\'; printf "$T"' % D
t.send(cmd + "\r\n")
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
        if idle > 1.2 and T.encode() in buf:
            break
raw = bytes(buf)
print("raw 头：", raw[:40])
print("raw 尾：", raw[-40:])
a, b = raw.find(S.encode()), raw.rfind(T.encode())
print("a,b:", a, b)
body = raw[a + len(S):b].lstrip(b"\r\n")
print("body头:", body[:20])
print("body尾:", body[-20:])
print("body 行数:", len(body.split(b"\n")))
got = un_l(body)
print("got:", len(got), got[:6].hex(), got[-6:].hex())
t.close()
