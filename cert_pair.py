# -*- coding: utf-8 -*-
import os, base64, hashlib, sys

POLICY = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy"
F1 = r"F:\motorola\E6\MOTO E6 证书\.policy\_certmgt_domain_DOMAIN.162-1.cer"
F2 = r"F:\motorola\E6\MOTO E6 证书\mpkg\Signed_Mscreen_E6_1.2_EzXApp-Certificate-1-1.cer"

def tlv(b, o):
    t = b[o]; l = b[o + 1]
    if l < 0x80:
        return t, l, o + 2, o + 2 + l
    n = l & 0x7f
    l = int.from_bytes(b[o + 2:o + 2 + n], "big")
    s = o + 2 + n
    return t, l, s, s + l

def kids(b, s, e):
    o = s
    while o < e:
        t, l, cs, ce = tlv(b, o)
        yield t, cs, ce, o
        o = ce

OIDS = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
        "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber",
        "2.5.29.14": "SKI", "2.5.29.35": "AKI", "2.5.29.15": "KeyUsage",
        "2.5.29.19": "BasicConstraints", "2.5.29.37": "EKU",
        "1.2.840.113549.1.1.5": "sha1WithRSA",
        "1.2.840.113549.1.1.11": "sha256WithRSA",
        "1.2.840.113549.1.1.4": "md5WithRSA",
        "1.2.840.113549.1.1.1": "rsaEncryption"}

def oid(b, s, e):
    v = b[s:e]; parts = []; n = 0
    for x in v:
        n = (n << 7) | (x & 0x7f)
        if not x & 0x80:
            parts.append(n); n = 0
    if not parts:
        return "?"
    f = parts[0]
    r = ".".join([str(f // 40), str(f % 40)] + [str(p) for p in parts[1:]])
    return OIDS.get(r, r)

def dn(b, s, e):
    parts = []
    for t, cs, ce, to in kids(b, s, e):
        if t != 0x31:
            continue
        for t2, cs2, ce2, to2 in kids(b, cs, ce):
            if t2 != 0x30:
                continue
            items = list(kids(b, cs2, ce2))
            if len(items) >= 2:
                parts.append("%s=%s" % (oid(b, items[0][1], items[0][2]),
                                        b[items[1][1]:items[1][2]].decode("latin1")))
    return ", ".join(parts)

def parse(der):
    t, l, s, e = tlv(der, 0)
    top = list(kids(der, s, e))
    tbs = top[0]; sigalg = top[1]; sigv = top[2]
    d = {}
    items = list(kids(der, tbs[1], tbs[2]))
    has_ver = items[0][0] == 0xA0
    idx = 1 if has_ver else 0
    d["version"] = (der[items[0][1]] + 1) if has_ver else 1
    d["serial"] = der[items[idx][1]:items[idx][2]].hex().upper().lstrip("0")
    d["sigalg"] = oid(der, items[idx + 1][1], items[idx + 1][2])
    iss = items[idx + 2]; val = items[idx + 3]; sub = items[idx + 4]; spki = items[idx + 5]
    d["iss"] = dn(der, iss[1], iss[2]); d["sub"] = dn(der, sub[1], sub[2])
    vt = list(kids(der, val[1], val[2]))
    d["val"] = "%s -> %s" % (der[vt[0][1]:vt[0][2]].decode("latin1"),
                             der[vt[1][1]:vt[1][2]].decode("latin1"))
    sp = list(kids(der, spki[1], spki[2]))
    d["pkalg"] = oid(der, sp[0][1], sp[0][2])
    key = der[sp[1][1] + 1:sp[1][2]]
    kt, kl, ks, ke = tlv(key, 0)
    ki = list(kids(key, ks, ke))
    n = int.from_bytes(key[ki[0][1]:ki[0][2]], "big")
    ex = int.from_bytes(key[ki[1][1]:ki[1][2]], "big")
    d["n"], d["e"], d["bits"] = n, ex, n.bit_length()
    d["pkfp"] = hashlib.sha1(n.to_bytes((n.bit_length() + 7) // 8, "big")).hexdigest()
    d["SKI"] = d["AKI"] = d["KU"] = d["BC"] = None; d["EKU"] = []
    ext = [x for x in items[6:] if x[0] == 0xA3]
    if ext:
        for t3, cs3, ce3, to3 in kids(der, ext[0][1], ext[0][2]):
            for t4, cs4, ce4, to4 in kids(der, cs3, ce3):
                if t4 != 0x30:
                    continue
                ei = list(kids(der, cs4, ce4))
                name = oid(der, ei[0][1], ei[0][2])
                v = der[ei[-1][1]:ei[-1][2]]
                if name == "SKI":
                    d["SKI"] = v.hex().upper()
                elif name == "AKI":
                    for t5, cs5, ce5, to5 in kids(v, tlv(v, 0)[2], tlv(v, 0)[3]):
                        if t5 == 0x80:
                            d["AKI"] = v[cs5:ce5].hex().upper()
                elif name == "KeyUsage":
                    d["KU"] = v[1:].hex().upper()
                elif name == "BasicConstraints":
                    ca = any(x[0] == 0x01 and der[x[1]] for x in kids(v, tlv(v, 0)[2], tlv(v, 0)[3]))
                    d["BC"] = "CA=TRUE" if ca else "CA=FALSE"
                elif name == "EKU":
                    d["EKU"] = [oid(der, x[1], x[2]) for x in kids(v, tlv(v, 0)[2], tlv(v, 0)[3])]
    sv = der[sigv[1]:sigv[2]]
    d["sig"] = sv[1:]
    d["tbs_full"] = der[s:tbs[2]]
    return d

def rsavfy(pub, tbs_full, sig):
    n = pub["n"]; e = pub["e"]
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    di = bytes.fromhex("3021300906052b0e03021a05000414") + hashlib.sha1(tbs_full).digest()
    pad = b"\x00\x01" + b"\xff" * (k - 3 - len(di)) + b"\x00" + di
    return em == pad

def load_policy():
    out = []
    for fn in ("_certmgt_domain.txt", "_devdomain.txt"):
        txt = open(os.path.join(POLICY, fn), "rb").read().decode("latin1")
        cur, tag = None, fn
        for line in txt.split("\n"):
            s = line.strip()
            if s.startswith("domain:"):
                cur = {"domain": s[7:].strip(), "src": tag, "type": "?", "allow": "-"}
            elif s.startswith("type:"):
                cur["type"] = s[5:].strip()
            elif s.startswith("allowinstall:"):
                cur["allow"] = s[13:].strip()
            elif s.startswith("rootcert:"):
                cur["der"] = base64.b64decode(s[9:].strip())
                out.append(cur)
    return out

files = [("固件 policy: DOMAIN.162-1", F1), ("签名包: Signed_Mscreen_E6_1.2 / EzXApp-Certificate-1-1", F2)]
parsed = []
for label, p in files:
    raw = open(p, "rb").read()
    print("=" * 78)
    print(label)
    print("  文件: %s" % p)
    print("  大小: %d B   SHA256: %s" % (len(raw), hashlib.sha256(raw).hexdigest()))
    # 若是 PEM/base64 包装则解出 DER
    if raw[:1] == 0x30 and raw[1] not in (0x80, 0x81, 0x82):
        der = raw
    else:
        i = raw.find(b"-----BEGIN")
        body = b"".join([l for l in raw.split(b"\n") if not l.startswith(b"-----")])
        try:
            der = base64.b64decode(body)
            print("  [包装] 从 PEM/文本中解出 DER %d B" % len(der))
        except Exception as ex:
            der = raw; print("  [警告] 解包失败 %s" % ex)
    d = parse(der)
    parsed.append(d)
    print("  版本 %d   serial %s   签名算法 %s" % (d["version"], d["serial"], d["sigalg"]))
    print("  subject: %s" % d["sub"])
    print("  issuer : %s" % d["iss"])
    print("  有效期 : %s" % d["val"])
    print("  密钥   : %s %d bit  e=%d" % (d["pkalg"], d["bits"], d["e"]))
    print("  公钥SHA1: %s" % d["pkfp"])
    print("  SKI / AKI : %s / %s" % (d["SKI"], d["AKI"]))
    print("  KeyUsage: %s   BC=%s   EKU=%s" % (d["KU"], d["BC"], d["EKU"]))
    print("  自签?   : %s" % ("通过" if rsavfy(d, d["tbs_full"], d["sig"]) else "不通过"))
    print()

print("=" * 78)
print("A) 两张互相验：")
print("   用 162-1(固件) 公钥验 EzXApp 证书签名 -> %s" % ("通过" if rsavfy(parsed[0], parsed[1]["tbs_full"], parsed[1]["sig"]) else "失败"))
print("   用 EzXApp 证书公钥验 162-1 签名 -> %s" % ("通过" if rsavfy(parsed[1], parsed[0]["tbs_full"], parsed[0]["sig"]) else "失败"))
print("   公钥指纹相同? -> %s" % ("是（同一公钥）" if parsed[0]["pkfp"] == parsed[1]["pkfp"] else "否"))
print()

print("B) 用 policy 里每张域根公钥去验 EzXApp 证书的签名（找它的签发者）：")
for it in load_policy():
    dp = parse(it["der"])
    ok = rsavfy(dp, parsed[1]["tbs_full"], parsed[1]["sig"])
    print("   %-16s type%-2s allow%-3s -> %s" % (it["domain"], it["type"], it["allow"], "通过 ★" if ok else "失败"))
print()

print("C) 用 EzXApp 证书公钥去验 policy 各域根的签名：")
for it in load_policy():
    dp = parse(it["der"])
    ok = rsavfy(parsed[1], dp["tbs_full"], dp["sig"])
    print("   %-16s -> %s" % (it["domain"], "通过 ★" if ok else "失败"))
