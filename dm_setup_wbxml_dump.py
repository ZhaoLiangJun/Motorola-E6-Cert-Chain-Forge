# -*- coding: utf-8 -*-
"""结构化解码 EZX OMA-DM 的 .wbxml 设备树归档（无官方 tag table，按实测 token 语法还原）"""
import sys, os

TAG = {
    0x5E: "FILE_START",
    0x5D: "NODE_START",
    0x5C: "IS_NODE",
    0x57: "TYPE",
    0x5A: "ACL",
    0x56: "FORMAT",
    0x48: "DATA",
    0x01: "END",
    0xC3: "STR",
}

TYPE_NAME = {0x00: "null", 0x01: "chr?", 0x02: "int?", 0x03: "chr", 0x04: "int?",
             0x05: "node", 0x06: "bin?", 0x07: "bool?"}

ACL_BITS = [(0x01, "Exec"), (0x02, "Delete"), (0x04, "Add"), (0x08, "Replace"), (0x10, "Get")]


def acl_str(v):
    return "|".join(n for b, n in ACL_BITS if v & b) or "none"


def decode(path):
    b = open(path, "rb").read()
    # WBXML header: version, public id, charset, string table length
    p = 0
    version = b[0]; p = 1
    def mbu(p):
        v = 0
        while True:
            c = b[p]; p += 1
            v = (v << 7) | (c & 0x7F)
            if not c & 0x80:
                return v, p
    pub, p = mbu(p)
    charset, p = mbu(p)
    stlen, p = mbu(p)
    print(f"# {os.path.basename(path)}  size={len(b)}  wbxml_ver={version} pubid={pub} charset={charset} strtbl={stlen}")
    depth = 0
    out = []
    while p < len(b):
        t = b[p]; p += 1
        if t == 0x01:
            depth = max(0, depth - 1)
            continue
        if t == 0xC3:
            ln, p = mbu(p)
            s = b[p:p + ln]; p += ln
            try:
                txt = s.decode("utf-8")
            except UnicodeDecodeError:
                txt = s.hex()
            out.append(("  " * depth) + f"STR  {txt!r}")
            continue
        name = TAG.get(t, f"TOK_{t:02X}")
        if name == "NODE_START":
            depth += 1
            out.append(("  " * (depth - 1)) + "NODE")
            continue
        if name in ("TYPE", "ACL", "FORMAT", "DATA"):
            # 值紧跟其后（STR token），由下一轮处理；这里只记录字段名
            out.append(("  " * depth) + f"{name}:")
            continue
        if name == "IS_NODE":
            out.append(("  " * depth) + "kind=node")
            continue
        out.append(("  " * depth) + name)
    return out


if __name__ == "__main__":
    for f in sys.argv[1:]:
        for line in decode(f):
            print(line)
        print()
