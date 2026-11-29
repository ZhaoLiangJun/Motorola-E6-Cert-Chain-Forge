# -*- coding: utf-8 -*-
"""生成 CG37 全量解码文本（表格 + 证书 + 二进制布局）"""
import os, struct

S = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37"
OUT = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\CG37_安全设置解码.txt"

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
            out.append(f"{OID.get(oid.hex(), oid.hex())}={val.decode('utf-16-be' if t4 == 0x1E else 'utf-8','replace')}")
    return ", ".join(out)

def certinfo(path):
    b = open(path, "rb").read()
    _, c, _ = der(b, 0)
    _, tbs, _ = der(c, 0)
    p = 0
    if tbs[0] == 0xA0:
        _, _, p = der(tbs, 0)
    _, ser, p = der(tbs, p)
    _, alg, p = der(tbs, p)
    _, iss, p = der(tbs, p)
    _, val, p = der(tbs, p)
    _, sub, p = der(tbs, p)
    _, spki, p = der(tbs, p)
    v = []
    while p and len(v) < 2:
        break
    q = 0
    while q < len(val):
        t, s, q = der(val, q)
        v.append(s.decode("ascii"))
    _, aid, q2 = der(spki, 0)
    _, bits, q2 = der(spki, q2)
    _, rsaseq, _ = der(bits[1:], 0)
    _, mod, _ = der(rsaseq, 0)
    return dict(sub=name(sub), iss=name(iss), ser=ser.hex().upper(), nb=v[0], na=v[-1],
                bits=len(mod) * 8, size=len(b))

L = []
A = L.append
A("=" * 92)
A("CG37 / /usr/securesetup（roflash4）全量解码")
A("来源：E6E_CMCC_Nolock_R535C12_G_11.85.06R\\CG37   共 51 文件 / 28918 字节")
A("=" * 92)

A("\n【1】目录结构")
for dp, dn, fn in os.walk(S):
    rel = os.path.relpath(dp, S).replace("\\", "/")
    A(f"  {rel}/" + (f"   ({len(fn)} 文件)" if fn else "   (空)"))
    for n in sorted(fn):
        A(f"      {n:<46} {os.path.getsize(os.path.join(dp,n))}")

A("\n【2】ezx_security.cfg / 版本 / 时间戳")
for f in ("ezx_security.cfg", "ezx_setup_version.txt", "ezx_timestamp.cfg"):
    A(f"  --- {f} ---")
    for line in open(os.path.join(S, f), encoding="utf-8"):
        A("    " + line.rstrip())

A("\n【3】.policy/_devdomain.txt —— 设备域定义（X.509 根证书按域绑定）")
txt = open(os.path.join(S, ".policy", "_devdomain.txt"), encoding="utf-8").read()
for blk in txt.split("\n\n"):
    kv = dict(l.split(": ", 1) for l in blk.strip().splitlines() if ": " in l)
    if not kv:
        continue
    A(f"  domain={kv.get('domain'):<14} type={kv.get('type')}  rootcert(base64,{len(kv.get('rootcert',''))}字符)")
    try:
        import base64
        cb = base64.b64decode(kv["rootcert"] + "=" * ((4 - len(kv["rootcert"]) % 4) % 4))
        p2 = os.path.join(S, "cert", "x509", "_.tmp.cer")
        open(p2, "wb").write(cb)
        ci = certinfo(p2)
        A(f"      证书主题: {ci['sub']}")
        A(f"      签发者  : {ci['iss']}")
        A(f"      有效期  : {ci['nb']} → {ci['na']}   RSA {ci['bits']} bit   serial {ci['ser']}")
        os.remove(p2)
    except Exception as e:
        A(f"      [根证书解析失败] {e}")

A("\n【4】.policy/_certmgt_domain.txt —— 允许安装（allowinstall）的证书域")
for blk in open(os.path.join(S, ".policy", "_certmgt_domain.txt"), encoding="utf-8").read().split("\n\n"):
    kv = dict(l.split(": ", 1) for l in blk.strip().splitlines() if ": " in l)
    if kv:
        A(f"  domain={kv.get('domain'):<14} type={kv.get('type')}  allowinstall={kv.get('allowinstall')}")

A("\n【5】.policy/_service_ctl.txt —— 四个域的 TAPI 能力授权（可读版策略）")
for blk in open(os.path.join(S, ".policy", "_service_ctl.txt"), encoding="utf-8").read().split("\n\n"):
    if not blk.strip():
        continue
    for line in blk.strip().splitlines():
        A("  " + line)

A("\n【6】sc.policy —— 运行时权限矩阵（54 字节，count=25）")
b = open(os.path.join(S, "sc.policy"), "rb").read()
A("  十六进制: " + " ".join(f"{x:02X}" for x in b))
A(f"  头: count = {struct.unpack_from('<H', b, 0)[0]}   载荷 {len(b)-2} 字节")
A(f"  记录区: 2 字节/条 × {(len(b)-4)//2} 条   尾标: {b[-2]:#04x} {b[-1]:#04x}")
for i in range(0, (len(b) - 4) // 2):
    o = 2 + i * 2
    A(f"    #{i+1:02d}  0x{b[o]:02X} 0x{b[o+1]:02X}   (nibbles {b[o]>>4},{b[o]&15},{b[o+1]>>4},{b[o+1]&15})")

A("\n【7】sc.resource —— UI 权限提示文案表（25 条，偏移表 + 字符串池）")
b = open(os.path.join(S, "sc.resource"), "rb").read()
cnt, pool = struct.unpack_from("<HH", b, 0)
ents, o = [], 6
while o + 6 <= pool:
    ln, end = struct.unpack_from("<HI", b, o)
    ents.append((ln, end)); o += 6
ents.append((struct.unpack_from("<H", b, o)[0], len(b)))
A(f"  count={cnt}  字符串池起点=0x{pool:X}  表区=0x06-0x{o:X}")
prev = pool
for i, (ln, end) in enumerate(ents, 1):
    parts = b[prev:end].split(b"\x00")
    A(f"    #{i:02d}  0x{prev:04X}-0x{end:04X} {ln:>3}B   {parts[0].decode():<44} {parts[1].decode() if len(parts)>1 else ''}")
    prev = end

A("\n【8】sc_TAPI.imap —— TAPI 服务 id → 标签映射（15 条）")
b = open(os.path.join(S, "sc_TAPI.imap"), "rb").read()
A(f"  count={struct.unpack_from('<H', b, 0)[0]}")
o = 2
while o + 6 <= len(b):
    i1, ln = struct.unpack_from("<HH", b, o)
    s = b[o + 6:o + 6 + ln].decode("latin1")
    A(f"    id=0x{i1:02X}  len={ln}  name={s!r}")
    o += 6 + ln

A("\n【9】sc_DB.imap —— DB 表/列访问映射（50 条）")
b = open(os.path.join(S, "sc_DB.imap"), "rb").read()
A(f"  count={struct.unpack_from('<H', b, 0)[0]}")
o = 2
while o + 6 <= len(b):
    i1, ln = struct.unpack_from("<HH", b, o)
    t = b[o + 6:o + 6 + ln].decode("latin1")
    A(f"    id=0x{i1:02X}  {t}")
    o += 6 + ln

A("\n【10】cert/x509 证书清单（17 张，wtls 目录为空）")
for f in sorted(os.listdir(os.path.join(S, "cert", "x509"))):
    ci = certinfo(os.path.join(S, "cert", "x509", f))
    A(f"  {f}")
    A(f"     subject : {ci['sub']}")
    A(f"     issuer  : {ci['iss']}")
    A(f"     valid   : {ci['nb']} → {ci['na']}    RSA {ci['bits']} bit    {ci['size']} 字节    serial {ci['ser']}")

A("\n【11】drm 许可（25 个定长二进制）")
for f in sorted(os.listdir(os.path.join(S, "drm"))):
    p = os.path.join(S, "drm", f)
    x = open(p, "rb").read()
    A(f"  {f}  {len(x)} 字节  head={x[:4].hex()}  body@0x20={x[0x20:0x28].hex()}")

open(OUT, "w", encoding="utf-8-sig").write("\n".join(L) + "\n")
print(f"写入 {len(L)} 行 -> {OUT}")
