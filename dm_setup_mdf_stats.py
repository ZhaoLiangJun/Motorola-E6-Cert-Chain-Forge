# -*- coding: utf-8 -*-
"""解析 root.mdf（OMA-DM 设备树定义）并统计结构"""
import re, sys, collections

path = r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\setup\root.mdf"
lines = open(path, encoding="utf-8", errors="replace").read().splitlines()

nodes = []
cur = None
for ln in lines:
    s = ln.strip()
    if not s:
        continue
    m = re.match(r"^\[(.+)\]$", s)
    if m:
        cur = {"uri": m.group(1), "attrs": {}}
        nodes.append(cur)
        continue
    if cur is not None and ":" in s:
        k, v = s.split(":", 1)
        cur["attrs"].setdefault(k.strip(), v.strip())

print("节点(URI)总数:", len(nodes))

top = collections.Counter()
for n in nodes:
    seg = n["uri"].lstrip("./").split("/")[0] if n["uri"] not in (".", "/") else n["uri"]
    top[seg] += 1
print("\n一级分支节点数:")
for k, v in top.most_common():
    print(f"  {k:<24}{v}")

types = collections.Counter(n["attrs"].get("type", "?") for n in nodes)
print("\n数据类型分布:", dict(types))

exec_nodes = [n["uri"] for n in nodes if "Exec" in n["attrs"].get("access", "")]
print(f"\n服务器可直接 Exec 的节点({len(exec_nodes)}):")
for u in exec_nodes:
    print("  " + u)

# 关键分支：固件/Flex 升级链
print("\n可远程触发升级的节点:")
for n in nodes:
    u = n["uri"]
    if re.search(r"(Update|Download)", u) and n["attrs"].get("access"):
        print(f"  {u:<58} type={n['attrs'].get('type')} access={n['attrs'].get('access')}")

print("\n带外泄风险的个性化节点:")
for n in nodes:
    if re.search(r"Personal|IMSI|PhNum|CarId|CarName|DevId|OEM|FwV|SwV|FlexV|HwV", n["uri"]):
        print(f"  {n['uri']:<58} access={n['attrs'].get('access')}")
