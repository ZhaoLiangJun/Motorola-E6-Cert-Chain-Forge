# -*- coding: utf-8 -*-
"""检查工具生成的链与已签名 mpkg 里证书的有效期，和设备时钟（2000-01-01）对齐。"""
import os, glob, base64, tarfile, io, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

DIRS = [r"D:\DownLoads\Motorola\E6CERT\chains",
        r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\chains"]
for d in DIRS:
    if not os.path.isdir(d):
        print("（无）", d); continue
    print("### ", d)
    for c in sorted(glob.glob(os.path.join(d, "*"))):
        if os.path.isdir(c):
            print("  目录", os.path.basename(c), len(os.listdir(c)), "个文件")
            for f in sorted(os.listdir(c))[:8]:
                p = os.path.join(c, f)
                if f.lower().endswith((".pem", ".crt", ".cer", ".der")):
                    try:
                        raw = open(p, "rb").read()
                        if b"-----BEGIN" in raw:
                            cert = x509.load_pem_x509_certificate(raw)
                        else:
                            cert = x509.load_der_x509_certificate(raw)
                        print("    %-34s %s\n      有效期 %s → %s" % (
                            f[:34], cert.subject.rfc4514_string()[:60],
                            cert.not_valid_before_utc.strftime("%Y-%m-%d"),
                            cert.not_valid_after_utc.strftime("%Y-%m-%d")))
                    except Exception as e:
                        print("    ", f, "解析失败", e)

# 找已签名的 mpkg，看里面 desktop 的证书
print("\n### 已签名 mpkg")
cands = []
for base in (r"D:\DownLoads\Motorola\E6CERT", r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\out",
             r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\var_out"):
    if os.path.isdir(base):
        for f in glob.glob(os.path.join(base, "**", "*.mpkg"), recursive=True):
            cands.append(f)
print("找到 %d 个 mpkg" % len(cands))
for f in cands[-4:]:
    print("--", f)
    try:
        with tarfile.open(f, "r:gz") as tf:
            names = tf.getnames()
            desktops = [n for n in names if n.endswith(".desktop")]
            print("   desktop:", desktops)
            for dn in desktops[:2]:
                txt = tf.extractfile(dn).read()
                vals = {}
                for ln in txt.split(b"\n"):
                    if b"=" in ln:
                        k, v = ln.split(b"=", 1)
                        vals[k.strip()] = v.strip()
                for k in (b"EzXApp-Certificate-1-1", b"EzXApp-Certificate-1-2"):
                    if k in vals:
                        try:
                            cert = x509.load_der_x509_certificate(base64.b64decode(vals[k]))
                            print("   %s: %s | %s → %s" % (
                                k.decode(), cert.subject.rfc4514_string()[:50],
                                cert.not_valid_before_utc.strftime("%Y-%m-%d"),
                                cert.not_valid_after_utc.strftime("%Y-%m-%d")))
                        except Exception as e:
                            print("   ", k, "解析失败", e)
                for k in (b"Domain", b"EzXApp-Domain"):
                    if k in vals:
                        print("   %s = %s" % (k.decode(), vals[k][:70]))
    except Exception as e:
        print("   打开失败：", e)
