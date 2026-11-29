# -*- coding: utf-8 -*-
"""CG37 (/usr/securesetup) 深度解析：sc.* 二进制 + X.509 证书 + 消费者定位"""
import os, struct, re, sys, base64

R = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
S = os.path.join(R, "CG37")
ROOTFS = os.path.join(R, "CG43")

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]

# ---------- sc.resource：资源表（文案） ----------
def parse_resource(p):
    b = open(p, "rb").read()
    cnt, pool = u16(b, 0), u16(b, 2)
    print(f"[sc.resource] 共 {len(b)} 字节, 头: count={cnt}, 字符串池偏移=0x{pool:04X}")
    out = []
    o = 4
    while o + 6 <= pool:
        ln, off = u16(b, o), u32(b, o + 2)
        if off < pool or off >= len(b): break
        s = b[off:off + ln].split(b"\x00")[0].decode("utf-8", "replace")
        out.append((o, ln, off, s))
        o += 6
    for i, (o, ln, off, s) in enumerate(out, 1):
        print(f"  #{i:02d} @0x{o:04X} len={ln:<5} off=0x{off:04X}  {s!r}")
    return out

# ---------- sc.policy：权限矩阵 ----------
def parse_policy(p):
    b = open(p, "rb").read()
    print(f"[sc.policy] 共 {len(b)} 字节, 头: {u16(b,0)}")
    print("  原始: " + " ".join(f"{x:02X}" for x in b))
    body = b[2:]
    print(f"  载荷 {len(body)} 字节 / 2 域/字节 -> 行数 {len(body)}")
    return b

# ---------- sc_DB.imap ----------
def parse_dbimap(p):
    b = open(p, "rb").read()
    n = u16(b, 0)
    print(f"[sc_DB.imap] 声明 {n} 条, 实际 {len(b)} 字节")
    o, rows = 2, []
    while o + 6 <= len(b):
        oid, ln = u16(b, o), u16(b, o + 2)
        txt = b[o + 6:o + 6 + ln]
        if len(txt) < ln: break
        rows.append((oid, txt.decode("ascii", "replace")))
        o += 6 + ln
    for oid, t in rows:
        parts = t.split("|")
        op = parts[-1] if parts else "?"
        tbl = "|".join(parts[:-1])
        print(f"  0x{oid:02X}  {tbl:<34} {op}")
    print(f"  实际解析 {len(rows)} 条, 消耗 {o}/{len(b)} 字节")
    return rows

# ---------- sc_TAPI.imap ----------
def parse_tapiimap(p):
    b = open(p, "rb").read()
    n = u16(b, 0)
    print(f"[sc_TAPI.imap] 声明 {n} 条, {len(b)} 字节, 原始:")
    print("  " + " ".join(f"{x:02X}" for x in b))
    o = 2
    rows = []
    while o + 7 <= len(b):
        a, c, d = u16(b, o), u16(b, o + 2), u16(b, o + 4)
        ch = b[o + 6]
        rows.append((a, c, d, ch))
        o += 7
    for a, c, d, ch in rows:
        print(f"  条目 id=0x{a:02X}  f2={c} f3={d}  tag={chr(ch)!r}")
    return rows

# ---------- 极简 DER/X.509 解析 ----------
def der(b, o):
    t = b[o]; o += 1
    l = b[o]; o += 1
    if l & 0x80:
        k = l & 0x7F
        l = int.from_bytes(b[o:o + k], "big"); o += k
    return t, b[o:o + l], o + l

def parse_name(v):
    # SEQUENCE OF SET OF SEQUENCE {OID, value}
    out = []
    o = 0
    oidmap = {"55040a": "O", "55040b": "OU", "550403": "CN", "550406": "C", "550408": "ST",
              "550407": "L", "550405": "SN", "2a864886f70d010901": "emailAddress",
              "2b0601040182371501": "1.3.6.1.4.1.311.21.1"}
    while o < len(v):
        t1, s1, o = der(v, o)          # SET
        o2 = 0
        while o2 < len(s1):
            t2, s2, o2 = der(s1, o2)   # SEQUENCE
            o3 = 0
            t3, s3, o3 = der(s2, 0)    # OID
            t4, s4, o3 = der(s2, o3)   # value
            k = s3.hex()
            nm = oidmap.get(k, k)
            val = s4.decode("utf-8", "replace")
            if t4 == 0x1E:  # BMPString
                try: val = s4.decode("utf-16-be")
                except Exception: pass
            out.append(f"{nm}={val}")
    return ", ".join(out)

def parse_cert(path):
    b = open(path, "rb").read()
    t, cert, _ = der(b, 0)
    t, seq, _ = der(cert, 0)
    o = 0
    t, tbs, o = der(seq, o)
    p = 0
    if tbs[0] == 0xA0:                       # version
        _, _, p = der(tbs, 0)
    _, serial, p = der(tbs, p)
    _, sigalg, p = der(tbs, p)
    _, issuer, p = der(tbs, p)
    _, valid, p = der(tbs, p)
    _, subj, p = der(tbs, p)
    _, spki, p = der(tbs, p)
    # 有效期
    v = []
    q = 0
    while q < len(valid):
        _, s, q = der(valid, q)
        v.append(s.decode("ascii", "replace"))
    # 公钥
    _, alg, q2 = der(spki, 0)
    _, keybits, q2 = der(spki, q2)
    key = keybits[1:]
    # RSA 模长
    _, rsa, _ = der(key, 0)
    _, n, _ = der(rsa, 0)
    # 签名算法 OID
    _, alg2, _ = der(seq, o) if o < len(seq) else (0, b"", 0)
    return {
        "subject": parse_name(subj),
        "issuer": parse_name(issuer),
        "serial": serial.hex().upper() if len(serial) < 12 else "0x" + serial.hex().upper(),
        "not_before": v[0] if v else "?",
        "not_after": v[1] if len(v) > 1 else "?",
        "rsa_bits": len(n) * 8 if n else 0,
        "bytes": len(b),
    }

# ---------- 谁在读这些文件 ----------
def find_consumers(tokens):
    hits = {}
    for dp, dn, fn in os.walk(ROOTFS):
        for n in fn:
            p = os.path.join(dp, n)
            if os.path.getsize(p) > 8 * 1024 * 1024:
                continue
            try:
                b = open(p, "rb").read()
            except OSError:
                continue
            for t in tokens:
                if t.encode() in b:
                    hits.setdefault(t, []).append(
                        (os.path.relpath(p, ROOTFS).replace("\\", "/"), b))
    return hits

if __name__ == "__main__":
    print("=" * 70)
    parse_tapiimap(os.path.join(S, "sc_TAPI.imap"))
    print()
    parse_policy(os.path.join(S, "sc.policy"))
    print()
    rs = parse_resource(os.path.join(S, "sc.resource"))
    print()
    db = parse_dbimap(os.path.join(S, "sc_DB.imap"))
    print()
    print("=" * 70)
    for f in sorted(os.listdir(os.path.join(S, "cert", "x509"))):
        print(f"{f}")
        try:
            c = parse_cert(os.path.join(S, "cert", "x509", f))
            print(f"   subject : {c['subject']}")
            print(f"   issuer  : {c['issuer']}")
            print(f"   serial  : {c['serial']}   RSA {c['rsa_bits']} bit   {c['bytes']} 字节")
            print(f"   valid   : {c['not_before']} → {c['not_after']}")
        except Exception as e:
            print(f"   [解析失败] {e}")
