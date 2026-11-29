# -*- coding: utf-8 -*-
"""真机验证 pull_file：取回 MCleaner，用 desktop 里的官方证书验签。"""
import sys, os, hashlib, base64, tempfile
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
import e6forge as fg
from E6CertChainForge import DevTelnet
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

D = "/mmc/mmca1/.system/QTDownLoad/MCleaner"
t = DevTelnet("192.168.16.2", 23, "root", "")
t.login()
tmp = tempfile.mkdtemp()
exe = os.path.join(tmp, "MCleaner")
n = t.pull_file(D + "/MCleaner", exe, max_sec=90)
print("拉回字节数：", n, "本地大小：", os.path.getsize(exe))
# 先跑一次 md5 自证没有 CR 转换：看字节里是否有 0x0d 异常
raw = open(exe, "rb").read()
print("CR 数量（210KB 程序为 0 才正常）：", raw.count(b"\r"))
desc = t.run("cat %s/MCleaner.desktop" % D, 2.5)
t.close()

cert_b64 = fg.parse_desktop(desc).get("EzXApp-Certificate-1-1", "").strip()
sig_b64 = fg.parse_desktop(desc).get("EzXApp-Exec-RSA-SHA1", "").strip()
print("desktop 解析：cert=%d字符 sig=%d字符" % (len(cert_b64), len(sig_b64)))
der = base64.b64decode(cert_b64)
cert = x509.load_der_x509_certificate(der)
sig = base64.b64decode(sig_b64)
print("签名长度：", len(sig), "公钥位数：", cert.public_key().key_size)
print("SHA1(exec)：", hashlib.sha1(raw).hexdigest().upper())
try:
    cert.public_key().verify(sig, raw, padding.PKCS1v15(), hashes.SHA1())
    print("VERIFY=OK  —— 取回的字节与官方签名完全一致")
except Exception as e:
    print("VERIFY=FAIL ——", e)
