# -*- coding: utf-8 -*-
import sys, os
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

OCT = "01234567"


def un_l(buf: bytes) -> bytes:
    out = bytearray()
    pend = b""
    for ln in buf.split(b"\n"):
        if ln.endswith(b"\r"):
            ln = ln[:-1]
        ln = pend + ln
        pend = b""
        # sed l 折行：结尾是奇数个反斜杠 ⇒ 是续行标记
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


t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
# 18 个敏感字节 + 反斜杠/美元符 + 一条 120 字符长行（触发折行）
t.run("printf '\\001\\002\\011\\012\\015\\033\\040\\077\\100\\137\\177\\200\\237\\240\\377\\344\\270\\255' > /tmp/a.bin", 1.5)
t.run("printf '\\\\ \\044 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789\\012' >> /tmp/a.bin", 1.5)
expect = bytes([1, 2, 9, 10, 13, 27, 32, 63, 64, 95, 127, 128, 159, 160, 255, 228, 184, 173,
                92, 32, 36, 32]) + b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789\n"
print("设备大小：", t.run("ls -l /tmp/a.bin", 2).strip().split("\n")[1][:40])
raw = t.run("sed -n 'l' /tmp/a.bin", 3).encode("utf-8", "replace")
print("sed 输出：", raw)
body = raw.split(b"\r\n", 1)[1]
if body.endswith(b"# "):
    body = body[:-2]
got = un_l(body)
print("得到长度：", len(got), "期望：", len(expect))
print("一致：", got == expect)
if got != expect:
    for i, (a, b) in enumerate(zip(got, expect)):
        if a != b:
            print("首个差异 @%d: got %02x want %02x" % (i, a, b)); break
t.close()
