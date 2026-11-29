# -*- coding: utf-8 -*-
"""分析官方 libezxam.so：找出证书域查找路径、环境变量、解析格式。"""
import re, struct, sys

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxam.so.1.0.0"

data = open(P, "rb").read()
print("大小：%d 字节" % len(data))
print("ELF 头：", data[:4], "class:", "ELF32" if data[4] == 1 else "ELF64",
      "机器:", {0x28: "ARM", 0x3E: "x86-64", 0x03: "x86"}.get(struct.unpack("<H", data[18:20])[0]))

# 提取 ASCII 字符串
strs = [(m.start(), m.group().decode("latin-1")) for m in re.finditer(rb"[ -~]{4,}", data)]
print("字符串数：", len(strs))

KEYS = ["cmsec", "certmgt", "policy", "domain", ".cert", "162", "certificate", "CERTIFICATE",
        "ezxlocal", "securesetup", "appwrite", "invalid", "EZX", "cms", "sig", "verify",
        "BEGIN", "END", "base64", "sha1", "rsa", "RSA", ".txt", ".desktop", "mpkg", "install"]
hits = []
for off, s in strs:
    low = s.lower()
    if any(k.lower() in low for k in KEYS):
        hits.append((off, s))
print("命中字符串：", len(hits))
for off, s in hits:
    print("%08x  %s" % (off, s[:200]))
