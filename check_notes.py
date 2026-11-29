# -*- coding: utf-8 -*-
"""核对用户笔记里的说法：cmsec/appwrite 路径、策略文件位置、环境变量名、desktop 样本指纹。"""
import os, re, sys, hashlib, base64

ROOT = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "notes_check.txt")
lines = []


def w(s=""):
    lines.append(str(s))


paths = []
desktops = []
for dp, dns, fns in os.walk(ROOT):
    for fn in fns:
        p = os.path.join(dp, fn)
        rel = os.path.relpath(p, ROOT)
        low = rel.lower()
        if "cmsec" in low or "appwrite" in low or "certmgt" in low or "securesetup" in low:
            paths.append((rel, os.path.getsize(p)))
        if fn.lower().endswith(".desktop"):
            desktops.append(p)

w("== 1) 路径核对：cmsec / appwrite / certmgt / securesetup ==")
for rel, size in paths:
    w("  %-90s %d B" % (rel, size))
if not paths:
    w("  （固件目录里没有这些名字）")

w("")
w("== 2) 固件里带 EzXApp 键的 .desktop ==")
KEY = re.compile(r"^EzXApp-(Exec-RSA-SHA1|Certificate-[0-9A-Za-z_.-]+)\s*=\s*(\S*)", re.M)
KNOWN = {
    "34ED0AD4902EA07C33A3B88D221A0055DEE95B2F": "信安易卫士 / MCleaner",
    "F844792C2C63321D195C97086021018CF9C284BA": "MSN / msn",
    "4AD9393AB7A313D7A46AF989B368D17A1DB13B79": "随身黄页 / ctyp",
    "CAAB80572774A29018C650D562AE255E0C72428A": "摩托笔书 / contest",
    "A71E13FED46F2E4DD1188D4ADB9AB755A68F1C11": "万花筒 / wonhot",
}
found = 0
cert_sha1s = {}
for p in desktops:
    try:
        txt = open(p, "rb").read().decode("utf-8", "replace")
    except Exception:
        continue
    kv = dict(KEY.findall(txt))
    if not kv:
        continue
    found += 1
    rel = os.path.relpath(p, ROOT)
    exe = ""
    m = re.search(r"^Exec\s*=\s*(.+?)\s*$", txt, re.M)
    if m:
        exe = m.group(1)
    cert_b64 = kv.get("EzXApp-Certificate-1-1", "")
    sig_b64 = kv.get("EzXApp-Exec-RSA-SHA1", "")
    cert_sha1 = ""
    if cert_b64:
        try:
            cert_sha1 = hashlib.sha1(base64.b64decode(cert_b64)).hexdigest().upper()
            cert_sha1s[cert_sha1] = cert_sha1s.get(cert_sha1, 0) + 1
        except Exception:
            pass
    w("  %s" % rel)
    w("     Exec=%s  签名 %d 字符（%d 字节）" % (exe, len(sig_b64), len(sig_b64) * 3 // 4))
    w("     证书 SHA1=%s" % (cert_sha1 or "?"))
    # 同目录的 Exec 文件算 SHA1，跟用户笔记里的表对照
    d = os.path.dirname(p)
    cand = os.path.join(d, exe)
    if exe and os.path.isfile(cand):
        sha1 = hashlib.sha1(open(cand, "rb").read()).hexdigest().upper()
        w("     Exec SHA1=%s  %s" % (sha1, "← 笔记表里是 " + KNOWN[sha1] if sha1 in KNOWN else ""))

w("  合计 %d 个 desktop 带 EzXApp 键" % found)
w("")
w("== 3) 证书指纹分布 ==")
for k, v in sorted(cert_sha1s.items(), key=lambda x: -x[1]):
    w("  %s  ×%d" % (k, v))

w("")
w("== 4) 二进制里的相关字符串 ==")
PATS = [b"cmsec", b"appwrite", b"_certmgt_domain", b"policy_certmgt", b"certmgt",
        b"CERTMGT", b"_POLICY", b"securesetup", b"CMSEC"]
hits = {}
for dp, dns, fns in os.walk(ROOT):
    for fn in fns:
        p = os.path.join(dp, fn)
        try:
            if os.path.getsize(p) > 40 * 1024 * 1024:
                continue
            blob = open(p, "rb").read()
        except Exception:
            continue
        if b"\x00" not in blob[:4096] and not fn.lower().endswith((".so", ".bin", ".cfg", ".txt", ".desktop", ".qm")):
            continue
        for pat in PATS:
            if pat in blob:
                hits.setdefault(pat.decode(), []).append(os.path.relpath(p, ROOT))
for pat, ps in hits.items():
    w("  %-18s ×%d  例：%s" % (pat, len(ps), ", ".join(ps[:3])))

open(OUT, "w", encoding="utf-8").write("\n".join(lines))
print(OUT)
