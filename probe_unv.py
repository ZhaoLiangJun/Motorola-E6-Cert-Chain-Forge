# -*- coding: utf-8 -*-
import sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet


def un_v(buf: bytes) -> bytes:
    out = bytearray()
    for ln in buf.split(b"\n"):
        if ln.endswith(b"\r"):
            ln = ln[:-1]
        i = 0
        while i < len(ln):
            c = ln[i]
            if c == 0x4D and ln[i + 1:i + 2] == b"-" and i + 2 < len(ln):
                n = ln[i + 2]
                if n == 0x5E and i + 3 < len(ln):
                    x = ln[i + 3]
                    out.append(0x80 + (x - 0x40 if x != 0x3F else 0x7F))
                    i += 4
                    continue
                if n == 0x3F:
                    out.append(0xFF)
                    i += 3
                    continue
                out.append(0x80 + n)
                i += 3
                continue
            if c == 0x5E and i + 1 < len(ln):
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


expect = bytes([1, 2, 9, 10, 13, 27, 32, 63, 64, 95, 127, 128, 159, 160, 255, 228, 184, 173])
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
t.run("rm -f /tmp/t.bin; printf '\\001\\002\\011\\012\\015\\033\\040\\077\\100\\137\\177\\200\\237\\240\\377\\344\\270\\255' > /tmp/t.bin", 2)
raw = t.run("cat -v /tmp/t.bin", 3).encode("utf-8", "replace")
print("cat -v：", raw)
body = raw.split(b"\r\n", 1)[1]
if body.endswith(b"# "):
    body = body[:-2]
if body.endswith(b"\r\n"):
    body = body[:-2]
got = un_v(body)
print("解码：", got.hex())
print("期望：", expect.hex())
print("一致：", got == expect)
t.close()
