# -*- coding: utf-8 -*-
"""EZX 固件包全量盘点：分区镜像 + 已解包分区的内容统计"""
import os, struct, collections, csv, json

ROOT = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
OUT = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat"

MAGICS = {
    b"\x45\x3d\xcd\x28": "cramfs (LE)",
    b"\x85\x19\x01\xe0": "JFFS2 (LE)",
    b"\x45\x3d\xcd\x28\x00": "cramfs",
}

def probe(path, maxscan=2 * 1024 * 1024):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(4096)
        found = {}
        if head[:4] == b"\x45\x3d\xcd\x28":
            found["cramfs"] = 0
        if head[:2] == b"\x85\x19":
            found["jffs2"] = 0
        # 找第一个非 0xFF 偏移
        first_data = None
        f.seek(0)
        chunk = f.read(min(size, maxscan))
        for i in range(0, len(chunk), 4096):
            if chunk[i:i + 4096] != b"\xff" * len(chunk[i:i + 4096]):
                first_data = i
                break
        # 在头部 8KB 内查找文件系统魔数
        for off in range(0, min(len(head) - 4, 4096)):
            if head[off:off + 4] == b"\x45\x3d\xcd\x28":
                found.setdefault("cramfs", off)
    return size, found, first_data


def ext_hist(files):
    h = collections.Counter()
    for f in files:
        e = os.path.splitext(f)[1].lower() or "(无扩展名)"
        h[e] += 1
    return h


def walk(root):
    files = []
    dirs = 0
    for dp, dn, fn in os.walk(root):
        dirs += len(dn)
        for n in fn:
            p = os.path.join(dp, n)
            try:
                files.append((p, os.path.getsize(p)))
            except OSError:
                pass
    return files, dirs


print("########## A. 分区镜像 (.smg) ##########")
rows = []
for n in sorted(os.listdir(ROOT)):
    if not n.lower().endswith(".smg"):
        continue
    p = os.path.join(ROOT, n)
    size, fs, first = probe(p)
    with open(p, "rb") as f:
        head = f.read(64)
    kind = "空白/全FF" if first is None else "/".join(f"{k}@0x{v:X}" for k, v in fs.items()) or "原始数据/裸镜像"
    rows.append((n, size, kind, head[:16].hex(" ")))
    print(f"{n:<12}{size:>10}  {kind:<22} {head[:16].hex(' ')}")

print("\n########## B. 已解包分区 ##########")
summary = []
for d in sorted(x for x in os.listdir(ROOT) if os.path.isdir(os.path.join(ROOT, x))):
    base = os.path.join(ROOT, d)
    files, ndirs = walk(base)
    total = sum(s for _, s in files)
    top = sorted(x for x in os.listdir(base))
    h = ext_hist([f for f, _ in files])
    top5 = sorted(files, key=lambda x: -x[1])[:5]
    summary.append(dict(dir=d, files=len(files), dirs=ndirs, bytes=total,
                        top=top, ext=dict(h.most_common(12)), largest=top5))
    print(f"\n===== {d} : {len(files)} 文件 / {ndirs} 子目录 / {total:,} 字节 =====")
    print("  顶层:", ", ".join(top[:30]))
    print("  扩展名:", ", ".join(f"{k}:{v}" for k, v in h.most_common(10)))
    print("  最大文件:")
    for f, s in top5:
        print(f"    {s:>10}  {os.path.relpath(f, base)}")

with open(os.path.join(OUT, "分区盘点.json"), "w", encoding="utf-8") as f:
    json.dump(summary, f, ensure_ascii=False, indent=1)
print("\n已写 分区盘点.json")
