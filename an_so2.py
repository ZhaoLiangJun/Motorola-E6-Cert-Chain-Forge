# -*- coding: utf-8 -*-
"""分析官方 libezx-cmseccert.so：域文件路径、格式、查找优先级。"""
import re

P = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezx-cmseccert.so"
data = open(P, "rb").read()
print("大小：%d" % len(data))

strs = [(m.start(), m.group().decode("latin-1")) for m in re.finditer(rb"[ -~]{3,}", data)]
print("字符串数：", len(strs), "\n")

KEYS = ["cmsec", "certmgt", "domain", "policy", "ezxlocal", "securesetup", "appwrite",
        "certificate", "CERTIFICATE", "BEGIN", "END", "verify", "invalid", "allow",
        "getenv", "EZX_", "SHA1", "rsa", "RSA", "sig", ".txt", "desktop", "mpkg",
        "162", "root", "Load", "chain", "cert", "Cert"]
seen = set()
for off, s in strs:
    low = s.lower()
    if any(k.lower() in low for k in KEYS):
        if s in seen:
            continue
        seen.add(s)
        print("%08x  %s" % (off, s[:180]))
