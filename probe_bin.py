# -*- coding: utf-8 -*-
import sys, time, os, tempfile
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", "")
t.login()
print("login binmode:", t.binmode)
t.send(bytes([255, 253, 0]))          # IAC DO BINARY：请求对端按原字节发
t.pump(1.2)
print("after DO BINARY, binmode:", t.binmode, "| tail:", repr(t.text[-160:]))

p = "/mmc/mmca1/.system/QTDownLoad/MCleaner/MCleaner"
size = t.file_size(p)
print("size:", size)
tag = "E6Q%08d" % int(time.time() * 1000 % 10 ** 8)
mb, me = ("E6B" + tag).encode(), ("E6E" + tag).encode()
t.send("printf " + mb.decode() + "\r\n")
t.raw_pump(mb, 3)
t.send("cat %s; printf %s\r\n" % (p, me.decode()))
buf = t.raw_pump(me, 90)
idx = buf.rfind(me)
data = buf[:idx][-size:]
print("收到长度:", len(data), "CR:", data.count(b"\r"), "LF:", data.count(b"\n"))
if len(data) == size:
    print("长度吻合，可直接用")
else:
    alt = data.replace(b"\r\n", b"\n")
    print("去转换后长度:", len(alt), "是否等于原大小:", len(alt) == size)
    data = alt[-size:]
    print("取尾 %d 字节后 CR: %d" % (size, data.count(b"\r")))
open(os.path.join(tempfile.mkdtemp(), "x.bin"), "wb").write(data)
t.close()
import hashlib
print("SHA1:", hashlib.sha1(data[:size]).hexdigest().upper())
