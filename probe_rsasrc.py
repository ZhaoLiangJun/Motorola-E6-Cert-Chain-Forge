# -*- coding: utf-8 -*-
"""用 rsa-src 的真实样本标定机制：证书从 desktop 取、签名值解密、SHA1 对比。"""
import base64, hashlib, re, sys
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, padding as sym
from cryptography.hazmat.primitives.asymmetric import padding

D = r"F:\motorola\E6\rsa-src"
text = open(D + r"\msn.desktop", encoding="utf-8", errors="replace").read()
keys = fg.parse_desktop(text)
cert_der = base64.b64decode(keys["EzXApp-Certificate-1-1"])
sig = base64.b64decode(keys["EzXApp-Exec-RSA-SHA1"])
data = open(D + r"\msn", "rb").read()
print("cert der len", len(cert_der), "sig len", len(sig), "file len", len(data))
leaf = x509.load_der_x509_certificate(cert_der)
print("subject:", leaf.subject.rfc4514_string())
print("issuer :", leaf.issuer.rfc4514_string())

# 标准 PKCS#1 v1.5 校验
try:
    leaf.public_key().verify(sig, data, padding.PKCS1v15(), hashes.SHA1())
    print("standard verify: OK")
except Exception as e:
    print("standard verify: FAIL", e)

# C 程序的机制：公钥“解密”整块，取最后 20 字节
n = leaf.public_key().public_numbers().n
e = leaf.public_key().public_numbers().e
block = pow(int.from_bytes(sig, "big"), e, n).to_bytes(len(sig), "big")
print("block head:", block[:12].hex(), "tail:", block[-40:].hex())
print("digest-in-sig :", block[-20:].hex())
print("file sha1     :", hashlib.sha1(data).hexdigest())
print("match:", block[-20:] == hashlib.sha1(data).digest())
# 找 DigestInfo 头（30 21 30 09 06 05 2b 0e 03 02 1a 05 00 04 14）
i = block.find(bytes.fromhex("3021300906052b0e03021a05000414"))
print("DigestInfo at:", i, "prefix:", block[:i].hex() if i >= 0 else None)

# 对比：官方 leaf（应用包里那张）与固件根
print("leaf serial", leaf.serial_number, "valid", leaf.not_valid_before_utc, leaf.not_valid_after_utc)
