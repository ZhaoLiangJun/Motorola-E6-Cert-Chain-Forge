# -*- coding: utf-8 -*-
"""分块 sed -n 'l' 取文件：每块长度必须精确，最后验官方签名。"""
import sys, time, os, tempfile, hashlib, base64
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg
from E6CertChainForge import DevTelnet
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def un_l(buf: bytes) -> bytes:
    out = bytearray()
    pend = b""
    for ln in buf.split(b"\n"):
        if ln.endswith(b"\r"):
            ln = ln[:-1]
        ln = pend + ln
        pend = b""
        nbs = len(ln) - len(ln.rstrip(b"\\"))
        if nbs % 2 == 1:
            pend = ln[:-1]
            continue
        if ln.endswith(b"$"):
            ln = ln[:-1]
        i = 0
        while i < len(ln):
            c = ln[i]
            if c == 0x5C and i + 1 < len(ln):
                n = ln[i + 1]
                if n in b"01234567" and i + 4 <= len(ln):
                    out.append(int(ln[i + 1:i + 4], 8) & 0xFF)
                    i += 4
                    continue
                mp = {0x74: 9, 0x72: 13, 0x6E: 10, 0x61: 7, 0x62: 8, 0x66: 12, 0x76: 11, 0x5C: 92}
                out.append(mp.get(n, n))
                i += 2
                continue
            out.append(c)
            i += 1
        out.append(0x0A)
    return bytes(out)


D = "/mmc/mmca1/.system/QTDownLoad/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
size = t.file_size(D + "/MCleaner")
tag = "E6C%06d" % (int(time.time()) % 10 ** 6)
t.run("T=%s" % tag, 1.0)
CHUNK, BS = 32768, 4096
data = bytearray()
off = 0
while off < size:
    cnt = min(CHUNK, size - off)
    k = off // BS
    n = (cnt + BS - 1) // BS
    cmd = "dd if=%s/MCleaner bs=%d skip=%d count=%d 2>/dev/null | sed -n 'l'; printf \"$T\"" % (D, BS, k, n)
    for attempt in range(3):
        t.send(cmd + "\r\n")
        buf = bytearray(); end = time.time() + 60; idle = 0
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
        idx = raw.rfind(tag.encode())
        seg = raw[:idx]
        seg = seg[seg.find(b"\n") + 1:]
        if seg.endswith(b"# "):          # 结尾的 shell 提示符，不是文件内容
            seg = seg[:-2]
        seg = seg.rstrip(b"\r\n") + b"\n"
        got = un_l(seg)
        if len(got) == cnt:
            break
        print("  块 %d 长度不对：%d/%d，重试" % (off, len(got), cnt))
    data += got
    off += cnt
print("合计：", len(data), "/", size)
desc = t.run("cat %s/MCleaner.desktop" % D, 2.5); t.close()
cert = x509.load_der_x509_certificate(base64.b64decode(fg.parse_desktop(desc)["EzXApp-Certificate-1-1"]))
sig = base64.b64decode(fg.parse_desktop(desc)["EzXApp-Exec-RSA-SHA1"])
print("SHA1：", hashlib.sha1(bytes(data)).hexdigest().upper())
try:
    cert.public_key().verify(sig, bytes(data), padding.PKCS1v15(), hashes.SHA1())
    print("VERIFY=OK 分块取回字节无损")
except Exception:
    print("VERIFY=FAIL")
