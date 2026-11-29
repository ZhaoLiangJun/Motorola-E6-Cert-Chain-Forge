# -*- coding: utf-8 -*-
"""确定性分块协议 + 逐行解码版 un_l。"""
import sys, time, os, tempfile, hashlib, base64
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg
from E6CertChainForge import DevTelnet
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def decode_line(ln: bytes) -> bytes:
    if ln.endswith(b"\r"):
        ln = ln[:-1]
    nbs = len(ln) - len(ln.rstrip(b"\\"))
    if nbs % 2 == 1:                 # sed l 的折行标记
        ln = ln[:-1]
    if ln.endswith(b"$"):            # 行结束标记
        ln = ln[:-1]
    out = bytearray()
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
    return bytes(out)


def un_l(buf: bytes) -> bytes:
    ends_nl = buf.endswith(b"\n")
    if ends_nl:
        buf = buf[:-1]
    raw_lines = buf.split(b"\n")
    # 把折行拼回整行
    merged, pend = [], b""
    for ln in raw_lines:
        ln = pend + ln
        pend = b""
        if len(ln) - len(ln.rstrip(b"\\")) % 2 == 1:
            pend = ln[:-1]
            continue
        merged.append(ln)
    if pend:
        merged.append(pend)
    out = b"\n".join(decode_line(l) for l in merged)
    return out + (b"\n" if ends_nl else b"")


def read_until(t, tag, max_sec=60, idle_need=1.2):
    buf = bytearray(); end = time.time() + max_sec; idle = 0.0
    tb = tag.encode()
    while time.time() < end:
        try:
            ch = t.s.recv(65536)
        except Exception:
            ch = b""
        if ch:
            buf += ch; idle = 0.0
        else:
            idle += 0.3
            if idle > idle_need and tb in buf:
                break
    return bytes(buf)


def pull(t, remote, size, log=None):
    S = "E6S%06d" % (int(time.time()) % 10 ** 6)
    T = S.replace("E6S", "E6T")
    t.run("S=%s; T=%s" % (S, T), 1.0)
    out = bytearray(); BS, CH = 4096, 32768; off = 0
    while off < size:
        cnt = min(CH, size - off)
        cmd = ('printf "$S"; dd if=%s bs=%d skip=%d count=%d 2>/dev/null | sed -n \'l\'; printf "$T"'
               % (remote, BS, off // BS, (cnt + BS - 1) // BS))
        got = b""
        for _ in range(3):
            t.send(cmd + "\r\n")
            raw = read_until(t, T)
            a, b = raw.find(S.encode()), raw.rfind(T.encode())
            if a < 0 or b <= a:
                continue
            body = raw[a + len(S):b]
            body = body.lstrip(b"\r\n")
            if body.endswith(b"# "):
                body = body[:-2]
            got = un_l(body)
            if len(got) == cnt:
                break
            got = b""
        if len(got) != cnt:
            return None, off
        out += got
        off += cnt
        if log:
            log(off, size)
    return bytes(out), off


D = "/mmc/mmca1/.system/QTDownLoad/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
size = t.file_size(D + "/MCleaner")
data, done = pull(t, D + "/MCleaner", size)
print("取回：", len(data) if data else 0, "/", size, "| 已到：", done)
desc = t.run("cat %s/MCleaner.desktop" % D, 2.5); t.close()
cert = x509.load_der_x509_certificate(base64.b64decode(fg.parse_desktop(desc)["EzXApp-Certificate-1-1"]))
sig = base64.b64decode(fg.parse_desktop(desc)["EzXApp-Exec-RSA-SHA1"])
print("SHA1：", hashlib.sha1(data).hexdigest().upper())
try:
    cert.public_key().verify(sig, data, padding.PKCS1v15(), hashes.SHA1())
    print("VERIFY=OK 字节无损")
except Exception:
    print("VERIFY=FAIL")
