# -*- coding: utf-8 -*-
"""用 sed -n 'l' 转义取回 MCleaner，再解码验签。"""
import sys, time, os, tempfile, hashlib, base64
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg
from E6CertChainForge import DevTelnet
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

OCT = "01234567"


def un_l(buf: bytes) -> bytes:
    """把 sed -n 'l' 的输出还原成原始字节（每行末尾的 $ 是行结束标记）。"""
    out = bytearray()
    pend = b""
    for ln in buf.split(b"\n"):
        if ln.endswith(b"\r"):
            ln = ln[:-1]
        ln = pend + ln
        pend = b""
        if ln.endswith(b"\\"):          # 长行折行：去掉反斜杠，拼下一段
            pend = ln[:-1]
            continue
        if ln.endswith(b"$"):
            ln = ln[:-1]
        i = 0
        while i < len(ln):
            c = ln[i]
            if c == 0x5C and i + 1 < len(ln):
                n = ln[i + 1]
                if n in b"01234567" and i + 3 < len(ln):
                    out.append(int(ln[i + 1:i + 4], 8) & 0xFF)
                    i += 4
                    continue
                mp = {0x74: 9, 0x72: 13, 0x6E: 10, 0x61: 7, 0x62: 8, 0x66: 12, 0x76: 11, 0x5C: 92}
                if n in mp:
                    out.append(mp[n])
                else:
                    out.append(n)
                i += 2
                continue
            out.append(c)
            i += 1
        out.append(0x0A)
    return bytes(out)


D = "/mmc/mmca1/.system/QTDownLoad/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
size = t.file_size(D + "/MCleaner"); t.run("echo READY", 1.0)
tag = "E6L%06d" % (int(time.time()) % 10 ** 6)
t.run("T=%s" % tag, 1.0)
t.send("sed -n 'l' %s/MCleaner; printf \"$T\"\r\n" % D)

buf = bytearray(); end = time.time() + 240; idle = 0
while time.time() < end:
    try:
        chunk = t.s.recv(65536)
    except Exception:
        chunk = b""
    if chunk:
        buf += chunk; idle = 0
    else:
        idle += 0.35
        if idle > 2.0 and tag.encode() in buf:
            break
raw = bytes(buf)
idx = raw.rfind(tag.encode())
seg = raw[:idx]
seg = seg[seg.find(b"\n") + 1:]
data = un_l(seg)
if len(data) > size:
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
