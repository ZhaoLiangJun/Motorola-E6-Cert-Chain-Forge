# -*- coding: utf-8 -*-
"""验证：cat 取回 + 逆向还原 CRLF 插入，能否字节无损。"""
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
size = t.file_size(D + "/MCleaner")
t.run("echo READY", 1.0)
t.send("cat %s/MCleaner\r\n" % D)

buf = bytearray()
end = time.time() + 120
idle = 0.0
while time.time() < end:
    try:
        chunk = t.s.recv(65536)
    except Exception:
        chunk = b""
    if chunk:
        buf += t._deescape(chunk)
        idle = 0.0
        if len(buf) > size * 1.4 + 8192:
            break
    else:
        idle += 0.35
        if idle > 1.5 and len(buf) > size:
            break

raw = bytes(buf)
print("原始收到：", len(raw), "字节；期望原文件：", size)
tail = raw[-int(size * 1.4) - 64:]
alt = tail.replace(b"\r\n", b"\n")
print("还原后：", len(alt), "字节；差：", len(alt) - size)
data = alt[-size:]
print("取尾 size 后：", len(data), "CR:", data.count(b"\r"))
desc = t.run("cat %s/MCleaner.desktop" % D, 2.5)
t.close()

p = os.path.join(tempfile.mkdtemp(), "MCleaner")
open(p, "wb").write(data)
cert = x509.load_der_x509_certificate(base64.b64decode(fg.parse_desktop(desc)["EzXApp-Certificate-1-1"]))
sig = base64.b64decode(fg.parse_desktop(desc)["EzXApp-Exec-RSA-SHA1"])
print("SHA1：", hashlib.sha1(data).hexdigest().upper())
try:
    cert.public_key().verify(sig, data, padding.PKCS1v15(), hashes.SHA1())
    print("VERIFY=OK 字节无损")
except Exception:
    print("VERIFY=FAIL")
