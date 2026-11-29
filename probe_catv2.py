# -*- coding: utf-8 -*-
"""cat -v 传输 + 精确解码 + 官方签名校验。"""
import sys, time, os, tempfile, hashlib, base64
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg
from E6CertChainForge import DevTelnet
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def un_v(buf: bytes) -> bytes:
    """把 cat -v 输出还原成原始字节。"""
    out = bytearray()
    for ln in buf.split(b"\n"):
        if ln.endswith(b"\r"):
            ln = ln[:-1]                      # telnet 给每个换行补的 CR
        i = 0
        while i < len(ln):
            c = ln[i]
            if c == 0x4D and ln[i + 1:i + 2] == b"-" and i + 2 < len(ln):   # 'M-'
                n = ln[i + 2]
                if n == 0x5E and i + 3 < len(ln):          # M-^X
                    x = ln[i + 3]
                    out.append(0x80 + (x - 0x40 if x != 0x3F else 0x7F))
                    i += 4
                    continue
                if n == 0x3F:                              # M-?
                    out.append(0xFF)
                    i += 3
                    continue
                out.append(0x80 + n)
                i += 3
                continue
            if c == 0x5E and i + 1 < len(ln):              # ^X
                x = ln[i + 1]
                if x == 0x3F:
                    out.append(0x7F)
                elif 0x40 <= x <= 0x5F:
                    out.append(x - 0x40)
                else:
                    out.append(x)
                i += 2
                continue
            out.append(c)
            i += 1
        out.append(0x0A)
    return bytes(out)


D = "/mmc/mmca1/.system/QTDownLoad/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
size = t.file_size(D + "/MCleaner"); t.run("echo READY", 1.0)
tag = "E6V%06d" % (int(time.time()) % 10 ** 6)
t.run("T=%s" % tag, 1.0)
t.send("cat -v %s/MCleaner; printf \"$T\"\r\n" % D)

buf = bytearray(); end = time.time() + 150; idle = 0
while time.time() < end:
    try:
        chunk = t.s.recv(65536)
    except Exception:
        chunk = b""
    if chunk:
        buf += t._deescape(chunk); idle = 0
    else:
        idle += 0.35
        if idle > 1.5 and tag.encode() in buf:
            break
raw = bytes(buf)
idx = raw.rfind(tag.encode())
seg = raw[:idx]
seg = seg[seg.find(b"\n") + 1:]           # 去掉第一行（命令回显）
data = un_v(seg)
if len(data) > size:                       # 只可能前面还粘着提示符，从尾部对齐
    data = data[-size:]
print("还原长度：", len(data), "| 期望：", size)
print("SHA1：", hashlib.sha1(data).hexdigest().upper())
desc = t.run("cat %s/MCleaner.desktop" % D, 2.5); t.close()
cert = x509.load_der_x509_certificate(base64.b64decode(fg.parse_desktop(desc)["EzXApp-Certificate-1-1"]))
sig = base64.b64decode(fg.parse_desktop(desc)["EzXApp-Exec-RSA-SHA1"])
try:
    cert.public_key().verify(sig, data, padding.PKCS1v15(), hashes.SHA1())
    print("VERIFY=OK 字节无损")
except Exception:
    print("VERIFY=FAIL")
