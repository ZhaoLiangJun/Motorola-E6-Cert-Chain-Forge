# -*- coding: utf-8 -*-
"""EZX OMA-DM /usr/setup 目录分析：WBXML 设备树归档 + root.bmdf 二进制树"""
import os, struct, sys

TYPE_NAME = {0x01: "bool", 0x03: "chr", 0x05: "node", 0x06: "bin", 0x02: "int"}
ACL_BITS = [(0x10, "Get"), (0x08, "Replace"), (0x04, "Add"), (0x02, "Delete"), (0x01, "Exec")]


def mbu(b, p):
    v = 0
    while True:
        c = b[p]; p += 1
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            return v, p


def acl_str(raw):
    if not raw:
        return ""
    v = raw[-1]
    return "/".join(n for bit, n in ACL_BITS if v & bit)


def decode_wbxml(path):
    b = open(path, "rb").read()
    p = 1
    _, p = mbu(b, p)  # pubid
    _, p = mbu(b, p)  # charset
    stl, p = mbu(b, p)  # strtbl len
    p += stl
    nodes = []
    cur = None
    last_field = None
    while p < len(b):
        t = b[p]; p += 1
        if t == 0x01:
            last_field = None   # 每个字段元素以 END 结束，节点本身到下一个 0x5D 才结束
            continue
        if t == 0xC3:
            ln, p = mbu(b, p)
            s = b[p:p + ln]; p += ln
            if cur is None:
                nodes.append({"name": None, "type": None, "acl": None, "fmt": None, "data": None})
                cur = nodes[-1]
            if last_field == "NAME":
                cur["name"] = s.decode("utf-8", "replace")
            elif last_field == "TYPE":
                cur["type"] = s[0] if s else 0
            elif last_field == "ACL":
                cur["acl"] = s
            elif last_field == "FORMAT":
                cur["fmt"] = s.decode("utf-8", "replace")
            elif last_field == "DATA":
                cur["data"] = s.decode("utf-8", "replace")
            last_field = None
            continue
        if t == 0x5D:
            cur = None; last_field = None
        elif t == 0x5C:
            last_field = "NAME"
        elif t in (0x57, 0x5A, 0x56, 0x48):
            last_field = {0x57: "TYPE", 0x5A: "ACL", 0x56: "FORMAT", 0x48: "DATA"}[t]
    return nodes


def dump_bmdf(path):
    b = open(path, "rb").read()
    print(f"# root.bmdf size={len(b)}")
    hdr = struct.unpack_from("<6I", b, 0)
    print("header u32[6] =", hdr, " ->", [hex(x) for x in hdr])
    # 第 2 个 dword 通常是指向字符串/名字区的偏移
    off = hdr[1]
    print(f"offset {off} 起的内容前 400 字节（ascii）:")
    chunk = b[off:off + 400]
    print("".join(chr(c) if 32 <= c < 127 else "|" for c in chunk))


if __name__ == "__main__":
    base = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\setup"
    for f in ("root.wbxml", "devdetail.wbxml"):
        nodes = decode_wbxml(os.path.join(base, f))
        print(f"\n===== {f}: {len(nodes)} 个节点 =====")
        for n in nodes:
            print(f"  {str(n['name']):<40} type={TYPE_NAME.get(n['type'], n['type'])}  acl={acl_str(n['acl']):<32} data={n['data']!r}")
    print()
    dump_bmdf(os.path.join(base, "root.bmdf"))

