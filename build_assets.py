# -*- coding: utf-8 -*-
"""把官方模板证书以 base64 注入 e6forge.py 的占位符。"""
import base64, io, os
from cryptography import x509
from cryptography.hazmat.primitives import serialization

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = r"F:\motorola\E6\MOTO E6 证书\.policy\_certmgt_domain_DOMAIN.162-1.cer"
LEAF = r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2_EzXApp-Certificate-1-1.cer"

def b64(path):
    raw = open(path, "rb").read()
    if b"-----BEGIN" in raw:
        der = x509.load_pem_x509_certificate(raw).public_bytes(serialization.Encoding.DER)
    else:
        der = raw
    return base64.b64encode(der).decode()

p = os.path.join(HERE, "e6forge.py")
txt = open(p, encoding="utf-8").read()
txt = txt.replace("@@ROOT_B64@@", b64(ROOT)).replace("@@LEAF_B64@@", b64(LEAF))
open(p, "w", encoding="utf-8").write(txt)
print("injected", len(b64(ROOT)), len(b64(LEAF)))
