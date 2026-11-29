# -*- coding: utf-8 -*-
"""校验新的默认桌面模板：证书 Base64 是否等于官方 leaf，签名能否验通 MCleaner。"""
import base64, hashlib, tarfile, glob, os, sys
import e6forge as fg
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as ap
from cryptography import x509

tpl = fg.DESKTOP_TEMPLATE
d = dict((k, v) for _, k, v in fg.parse_desktop_all(tpl))
print("字段数:", len(fg.parse_desktop_all(tpl)))
print("模板前 40 字:", repr(tpl[:40]))

cert_b64 = d["EzXApp-Certificate-1-1"]
der = base64.b64decode(cert_b64)
print("cert b64 len:", len(cert_b64), "DER:", len(der))
print("cert == official leaf:", der == fg.official_leaf_der())
c = x509.load_der_x509_certificate(der)
print("subject:", c.subject.rfc4514_string())
print("sha1:", hashlib.sha1(der).hexdigest().upper())

sig = base64.b64decode(d["EzXApp-Exec-RSA-SHA1"])
print("sig bytes:", len(sig))

# 找 MCleaner：先看 mpkg
mpkg = r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2.mpkg.tar.gz"
if not os.path.isfile(mpkg):
    alt = glob.glob(r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\**\*.mpkg.tar.gz", recursive=True)
    mpkg = alt[0] if alt else None
print("mpkg:", mpkg)
if mpkg:
    with tarfile.open(mpkg, "r:gz") as tf:
        mem = [m for m in tf.getmembers()
               if m.isfile() and m.name.strip("./").split("/")[-1] == "MCleaner"]
        if mem:
            data = tf.extractfile(mem[0]).read()
            print("MCleaner size:", len(data), "sha1:", hashlib.sha1(data).hexdigest())
            pub = c.public_key()
            try:
                pub.verify(sig, data, ap.PKCS1v15(), hashes.SHA1())
                print("签名验通（抄写无误）")
            except Exception as e:
                print("签名验不过:", type(e).__name__, e)
        else:
            print("mpkg 里没有 MCleaner:", names[:10])
