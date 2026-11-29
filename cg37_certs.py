# -*- coding: utf-8 -*-
"""CG37 证书与 sc.* 表 二次解析（修正 DER 层级）"""
import os, struct

S = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37"

def der(x, o):
    t = x[o]; o += 1
    l = x[o]; o += 1
    if l & 0x80:
        k = l & 0x7F
        l = int.from_bytes(x[o:o + k], "big"); o += k
    return t, x[o:o + l], o + l

OID = {"55040a": "O", "55040b": "OU", "550403": "CN", "550406": "C", "550408": "ST",
       "550407": "L", "550405": "SN", "2a864886f70d010901": "email"}

def name(v):
    out, o = [], 0
    while o < len(v):
        _, st, o = der(v, o)
        o2 = 0
        while o2 < len(st):
            _, sq, o2 = der(st, o2)
            _, oid, o3 = der(sq, 0)
            t4, val, o3 = der(sq, o3)
            s = val.decode("utf-16-be" if t4 == 0x1E else "utf-8", "replace")
            out.append(f"{OID.get(oid.hex(), oid.hex())}={s}")
    return ", ".join(out)

def cert(path):
    b = open(path, "rb").read()
    _, c, _ = der(b, 0)                 # Certificate
    _, tbs, _ = der(c, 0)               # tbsCertificate 内容
    p = 0
    if tbs[0] == 0xA0:
        _, _, p = der(tbs, 0)
    tser, ser, p = der(tbs, p)
    _, alg, p = der(tbs, p)
    _, iss, p = der(tbs, p)
    _, val, p = der(tbs, p)
    _, sub, p = der(tbs, p)
    _, spki, p = der(tbs, p)
    v, q = [], 0
    while q < len(val):
        t, s, q = der(val, q)
        v.append((t, s.decode("ascii")))
    _, aid, q2 = der(spki, 0)
    _, bits, q2 = der(spki, q2)
    key = bits[1:]
    _, rsaseq, _ = der(key, 0)
    _, mod, _ = der(rsaseq, 0)
    return dict(sub=name(sub), iss=name(iss), ser=ser.hex().upper(), val=v,
                bits=len(mod) * 8, size=len(b), algbits=len(key) * 8)

def res(path):
    b = open(path, "rb").read()
    cnt, pool = struct.unpack_from("<HH", b, 0)
    ents, o = [], 4
    while o + 6 <= pool:
        ln, end = struct.unpack_from("<HI", b, o)
        ents.append((ln, end)); o += 6
    if o + 2 <= pool:
        ents.append((struct.unpack_from("<H", b, o)[0], len(b)))
    print(f"[sc.resource] count={cnt} pool=0x{pool:X} 解析出 {len(ents)} 条")
    prev = pool
    for i, (ln, end) in enumerate(ents, 1):
        blk = b[prev:end].split(b"\x00")
        tag = blk[0].decode("ascii", "replace") if blk else ""
        txt = blk[1].decode("utf-8", "replace") if len(blk) > 1 else ""
        print(f"  #{i:02d} 0x{prev:04X}-0x{end:04X} ({ln:>3}B)  {tag:<44} {txt}")
        prev = end
    return ents

if __name__ == "__main__":
    res(os.path.join(S, "sc.resource"))
    print("\n" + "=" * 78)
    print(f"{'文件':<44}{'RSA':>5} {'字节':>5}  有效期")
    for f in sorted(os.listdir(os.path.join(S, "cert", "x509"))):
        try:
            c = cert(os.path.join(S, "cert", "x509", f))
        except Exception as e:
            print(f"{f:<44} [解析失败] {e}"); continue
        nb, na = c["val"][0][1], c["val"][-1][1]
        print(f"{f:<44}{c['bits']:>5} {c['size']:>5}  {nb} → {na}")
        print(f"    S: {c['sub']}")
        print(f"    I: {c['iss']}")
