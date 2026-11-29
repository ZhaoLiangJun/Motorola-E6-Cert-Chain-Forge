# -*- coding: utf-8 -*-
"""逐个检查链目录下 certs/ 里证书的有效期与主体/签发者关系。"""
import os, json
from cryptography import x509

for base in (r"D:\DownLoads\Motorola\E6CERT\chains",
             r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\chains"):
    if not os.path.isdir(base):
        continue
    print("###", base)
    for chain in sorted(os.listdir(base)):
        cd = os.path.join(base, chain, "certs")
        if not os.path.isdir(cd):
            continue
        print(" 链", chain)
        for f in sorted(os.listdir(cd)):
            p = os.path.join(cd, f)
            try:
                raw = open(p, "rb").read()
                cert = (x509.load_pem_x509_certificate(raw) if b"BEGIN" in raw
                        else x509.load_der_x509_certificate(raw))
                print("   %-22s %-46s %s → %s" % (
                    f, cert.subject.rfc4514_string()[:46],
                    cert.not_valid_before_utc.strftime("%Y-%m-%d"),
                    cert.not_valid_after_utc.strftime("%Y-%m-%d")))
                print("      签发者 %s" % cert.issuer.rfc4514_string()[:90])
            except Exception as e:
                print("   ", f, "解析失败", e)
