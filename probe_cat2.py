# -*- coding: utf-8 -*-
"""用 shell 变量藏标记，避免回显干扰；取结束标记前的数据再逆向还原。"""
import sys, time, os, tempfile, hashlib, base64
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg
from E6CertChainForge import DevTelnet
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

D = "/mmc/mmca1/.system/QTDownLoad/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", "")
t.login()
size = t.file_size(D + "/MCleaner"); t.run("echo READY", 1.0)
tag = "E6E%06d" % (int(time.time()) % 10 ** 6)
me = tag.encode()
t.run("T=%s" % tag, 1.0)                     # 先赋值，回显里不含真正的标记值
t.send("cat %s/MCleaner; printf \"$T\"\r\n" % D)

buf = bytearray(); end = time.time() + 120; idle = 0.0
while time.time() < end:
    try:
        chunk = t.s.recv(65536)
    except Exception:
        chunk = b""
    if chunk:
        buf += t._deescape(chunk); idle = 0.0
    else:
        idle += 0.35
        if idle > 1.5 and me in buf:
            break
raw = bytes(buf)
idx = raw.rfind(me)
print("找到标记：", idx >= 0, "| 数据段（含插入CR）：", idx)
seg = raw[:idx][-int(size * 1.4) - 4096:]
alt = seg.replace(b"\r\n", b"\n")
print("还原后段长：", len(alt), "| 末尾取 %d 后 CR：%d" % (size, alt[-size:].count(b"\r")))
data = alt[-size:]
print("SHA1：", hashlib.sha1(data).hexdigest().upper())
desc = t.run("cat %s/MCleaner.desktop" % D, 2.5); t.close()
cert = x509.load_der_x509_certificate(base64.b64decode(fg.parse_desktop(desc)["EzXApp-Certificate-1-1"]))
sig = base64.b64decode(fg.parse_desktop(desc)["EzXApp-Exec-RSA-SHA1"])
try:
    cert.public_key().verify(sig, data, padding.PKCS1v15(), hashes.SHA1())
    print("VERIFY=OK 字节无损")
except Exception:
    print("VERIFY=FAIL")
