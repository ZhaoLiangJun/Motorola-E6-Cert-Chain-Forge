# -*- coding: utf-8 -*-
"""CG43 rootfs 深度盘点"""
import os, collections, json, re

R = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43"
OUT = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat"

def sh(p): return os.path.join(R, p)

print("######## 1. 启动脚本 (etc/init.d) ########")
for n in sorted(os.listdir(sh("etc/init.d"))):
    p = sh(os.path.join("etc/init.d", n))
    if not os.path.isfile(p): continue
    try:
        txt = open(p, encoding="utf-8", errors="replace").read(400)
    except Exception:
        txt = ""
    first = next((l.strip("# ").strip() for l in txt.splitlines() if l.strip() and not l.startswith("#!")), "")
    print(f"  {n:<22}{os.path.getsize(p):>8}  {first[:96]}")

print("\n######## 2. rc 启动顺序 ########")
for d in ("etc/rc.d/rc2.d", "etc/rc.d/rc3.d", "etc/rc.d"):
    p = sh(d)
    if os.path.isdir(p):
        print(f"  [{d}] " + ", ".join(sorted(os.listdir(p))))

print("\n######## 3. 可执行目录盘点 ########")
for d in ("bin", "sbin", "usr/bin", "usr/sbin", "usr/SYSqtapp"):
    p = sh(d)
    if not os.path.isdir(p): continue
    items = sorted(os.listdir(p))
    if d == "usr/SYSqtapp":
        print(f"  [{d}] {len(items)} 项: " + ", ".join(items))
    else:
        print(f"  [{d}] {len(items)} 个: " + ", ".join(items))

print("\n######## 4. SYSqtapp 各应用规模 ########")
for n in sorted(os.listdir(sh("usr/SYSqtapp"))):
    p = sh(os.path.join("usr/SYSqtapp", n))
    if os.path.isdir(p):
        fs = [(os.path.join(dp, f), os.path.getsize(os.path.join(dp, f))) for dp, _, fn in os.walk(p) for f in fn]
        print(f"  {n:<22}{len(fs):>4} 文件 {sum(s for _, s in fs):>10,} 字节   主文件: "
              + ", ".join(os.path.basename(f) for f, _ in sorted(fs, key=lambda x: -x[1])[:3]))

print("\n######## 5. ELF 统计 ########")
elf = collections.Counter(); total = 0
for dp, _, fn in os.walk(R):
    for f in fn:
        p = os.path.join(dp, f)
        try:
            with open(p, "rb") as fh:
                m = fh.read(20)
        except OSError:
            continue
        if m[:4] == b"\x7fELF":
            total += 1
            if m[4] == 1: elf["ELF32"] += 1
            if m[5] == 1: elf["LE"] += 1
            if m[18:20] == b"\x28\x00": elf["ARM"] += 1
            elif m[18:20] == b"\x03\x00": elf["x86"] += 1
print(f"  ELF 文件总数 {total}: {dict(elf)}")

print("\n######## 6. 敏感关键词命中（配置文件/脚本/文本）########")
KW = ["simlock", "unlock", "nolock", "flexbit", "subsidy", "lock_code", "网络锁", "解锁",
      "telnet", "telnetd", "adbd", "debug", "factory", "secret", "passwd", "root:"]
hits = collections.defaultdict(list)
for dp, _, fn in os.walk(R):
    for f in fn:
        p = os.path.join(dp, f)
        try:
            if os.path.getsize(p) > 400_000: continue
            b = open(p, "rb").read()
        except OSError:
            continue
        if b"\x7fELF" in b[:4]: continue
        s = b.lower()
        for k in KW:
            if k.encode() in s or k.lower().encode() in s:
                rel = os.path.relpath(p, R)
                hits[k].append(rel)
for k, v in hits.items():
    print(f"  {k}: {len(v)} 处  ->  {', '.join(v[:6])}{' …' if len(v)>6 else ''}")
