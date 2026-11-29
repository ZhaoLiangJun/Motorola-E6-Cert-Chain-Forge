# -*- coding: utf-8 -*-
import os, base64, hashlib

ROOT = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy"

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
    d["SKI"] = d["AKI"] = d["KU"] = d["BC"] = None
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

def load(fn):
    txt = open(os.path.join(ROOT, fn), "rb").read().decode("latin1")
    out, cur = [], None
    for line in txt.split("\n"):
        s = line.strip()
        if s.startswith("domain:"):
            cur = {"domain": s[7:].strip(), "type": "?", "allow": "-"}
        elif s.startswith("type:"):
            cur["type"] = s[5:].strip()
        elif s.startswith("allowinstall:"):
            cur["allow"] = s[13:].strip()
        elif s.startswith("rootcert:"):
            cur["der"] = base64.b64decode(s[9:].strip())
            out.append(cur)
    return out

items = load("_certmgt_domain.txt") + load("_devdomain.txt")
uniq = {}
for it in items:
    d = parse(it["der"])
    u = uniq.setdefault(d["pkfp"], {"d": d, "doms": []})
    u["doms"].append("%s/type%s/allow%s/%dB" % (it["domain"], it["type"], it["allow"], len(it["der"])))

print("共 %d 条域记录，去重后 %d 把不同公钥\n" % (len(items), len(uniq)))
for i, (k, u) in enumerate(uniq.items(), 1):
    d = u["d"]
    print("[%d] %s" % (i, " ; ".join(u["doms"])))
    print("    subject : %s" % d["sub"])
    print("    issuer  : %s" % d["iss"])
    print("    serial  : %s | 有效期 %s | v%d" % (d["serial"], d["val"], d["version"]))
    print("    密钥    : %s %d bit e=%d" % (d["pkalg"], d["bits"], d["e"]))
    print("    公钥SHA1: %s" % d["pkfp"])
    print("    SKI/AKI : %s / %s   KU=%s BC=%s" % (d["SKI"], d["AKI"], d["KU"], d["BC"]))
    print("    自签?   : %s" % ("通过（同一对公私钥）" if rsavfy(d, d["tbs_full"], d["sig"]) else "不通过（由别的私钥签发）"))
    print()

keys = list(uniq.keys())
labels = [uniq[k]["doms"][0].split("/")[0] for k in keys]
w = max(len(x) for x in labels) + 4
print("交叉验签：行=用谁的公钥，列=验谁的签名")
print(("%-*s" % (w, "pub\\sig")) + "".join("%-*s" % (w, x) for x in labels))
for k in keys:
    row = ["通过" if rsavfy(uniq[k]["d"], uniq[k2]["d"]["tbs_full"], uniq[k2]["d"]["sig"]) else "失败" for k2 in keys]
    print(("%-*s" % (w, uniq[k]["doms"][0].split("/")[0])) + "".join("%-*s" % (w, r) for r in row))
