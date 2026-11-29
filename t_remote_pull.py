# -*- coding: utf-8 -*-
"""验证 e6remote：取回 MCleaner 并验官方签名。"""
import sys, hashlib, base64
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg
import e6remote as er
from E6CertChainForge import DevTelnet
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

D = "/mmc/mmca1/.system/QTDownLoad/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()
size = t.file_size(D + "/MCleaner")
print("设备大小：", size)
data, done = er.pull(t, D + "/MCleaner", size, progress=lambda a, b: None)
print("取回：", 0 if data is None else len(data), "| 到：", done)
desc = t.run("cat %s/MCleaner.desktop" % D, 2.5)
t.close()
if data is None:
    print("PULL_FAIL")
else:
    print("SHA1：", hashlib.sha1(data).hexdigest().upper())
    cert = x509.load_der_x509_certificate(base64.b64decode(fg.parse_desktop(desc)["EzXApp-Certificate-1-1"]))
    sig = base64.b64decode(fg.parse_desktop(desc)["EzXApp-Exec-RSA-SHA1"])
    try:
        cert.public_key().verify(sig, data, padding.PKCS1v15(), hashes.SHA1())
        print("VERIFY=OK 字节无损")
    except Exception:
        print("VERIFY=FAIL")
