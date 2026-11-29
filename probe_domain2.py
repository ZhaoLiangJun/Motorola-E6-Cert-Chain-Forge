# -*- coding: utf-8 -*-
"""看 _devdomain.txt 的结构（域名与 rootcert 摘要），并与 appwrite 的对照。"""
import sys, re, base64, hashlib
sys.path.insert(0, r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat")
from E6CertChainForge import DevTelnet

t = DevTelnet("192.168.16.2", 23, "root", ""); t.login()

txt = t.run("cat /usr/securesetup/.policy/_devdomain.txt", 3.5).replace("\r", "")
lines = [l for l in txt.split("\n")]
print("行数：", len(lines))
for l in lines[:40]:
    if l.startswith("rootcert:"):
        v = l.split(":", 1)[1].strip()
        print("rootcert: %d 字符  sha1=%s" % (len(v), hashlib.sha1(base64.b64decode(v)).hexdigest()[:16] if v else "-"))
    else:
        print(l[:120])
print()
appr = t.run("cat /ezxlocal/download/appwrite/cmsec/_certmgt_domain.txt", 3.5).replace("\r", "")
print("=== appwrite 文件解析 ===")
recs = []
cur = {}
for l in appr.split("\n"):
    if l.startswith("domain:"):
        cur = {"domain": l.split(":", 1)[1].strip()}
    elif l.startswith("rootcert:") and cur:
        v = l.split(":", 1)[1].strip()
        cur["root_len"] = len(v)
        try:
            der = base64.b64decode(v)
            cur["der_len"] = len(der)
            cur["sha1"] = hashlib.sha1(der).hexdigest()
        except Exception as e:
            cur["err"] = str(e)
    elif l.startswith("allowinstall:") and cur:
        cur["allow"] = l.split(":", 1)[1].strip()
        recs.append(cur); cur = {}
    elif l.startswith("type:") and cur:
        cur["type"] = l.split(":", 1)[1].strip()
for r in recs:
    print(r.get("domain"), "| type", r.get("type"), "| allow", r.get("allow"),
          "| b64", r.get("root_len"), "| der", r.get("der_len"), "| sha1", r.get("sha1", "")[:16])

print("\n=== 官方 securesetup 文件解析 ===")
off = t.run("cat /usr/securesetup/.policy/_certmgt_domain.txt", 3.5).replace("\r", "")
recs = []
cur = {}
for l in off.split("\n"):
    if l.startswith("domain:"):
        cur = {"domain": l.split(":", 1)[1].strip()}
    elif l.startswith("rootcert:") and cur:
        v = l.split(":", 1)[1].strip(); cur["root_len"] = len(v)
        try:
            der = base64.b64decode(v); cur["der_len"] = len(der); cur["sha1"] = hashlib.sha1(der).hexdigest()
        except Exception as e:
            cur["err"] = str(e)
    elif l.startswith("allowinstall:") and cur:
        cur["allow"] = l.split(":", 1)[1].strip(); recs.append(cur); cur = {}
    elif l.startswith("type:") and cur:
        cur["type"] = l.split(":", 1)[1].strip()
for r in recs:
    print(r.get("domain"), "| type", r.get("type"), "| allow", r.get("allow"),
          "| b64", r.get("root_len"), "| der", r.get("der_len"), "| sha1", r.get("sha1", "")[:16])
t.close()
