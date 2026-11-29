# -*- coding: utf-8 -*-
"""生成全固件文件清单 CSV"""
import os, csv

ROOT = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
OUT = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\固件文件清单.csv"

def kind(path, size):
    try:
        with open(path, "rb") as f:
            m = f.read(8)
    except OSError:
        return "读取失败"
    if m[:4] == b"\x7fELF":
        return "ELF可执行/库(ARM)"
    if m[:4] == b"\x45\x3d\xcd\x28":
        return "cramfs镜像"
    if m[:2] == b"\x85\x19":
        return "JFFS2"
    e = os.path.splitext(path)[1].lower()
    if e in (".so", ".0", ".1"):
        return "库文件"
    if e in (".cfg", ".txt", ".conf", ".ini"):
        return "配置"
    if e in (".sh"):
        return "脚本"
    if e in (".wbxml", ".mdf", ".bmdf"):
        return "DM树数据"
    if e in (".jar", ".jad"):
        return "Java应用"
    if e in (".gif", ".png", ".jpg", ".wav", ".mid", ".qm", ".dat", ".ttf"):
        return "资源"
    return "其它"

rows = []
for d in sorted(x for x in os.listdir(ROOT) if os.path.isdir(os.path.join(ROOT, x))):
    base = os.path.join(ROOT, d)
    for dp, dn, fn in os.walk(base):
        for n in fn:
            p = os.path.join(dp, n)
            try:
                s = os.path.getsize(p)
            except OSError:
                continue
            rel = os.path.relpath(p, base).replace("\\", "/")
            rows.append((d, rel, s, kind(p, s)))

with open(OUT, "w", encoding="utf-8-sig", newline="") as f:
    w = csv.writer(f)
    w.writerow(["分区", "分区内路径", "字节", "类型"])
    w.writerows(rows)
print(f"写入 {len(rows)} 行 -> {OUT}")
