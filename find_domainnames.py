# -*- coding: utf-8 -*-
import os,re
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
pat=re.compile(rb"DOMAIN\.1\d\d-1(?:-\d)?|162-1")
print("== 全盘 'DOMAIN.1xx-1' / '162-1' 字面 ==")
seen={}
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        p=os.path.join(dp,f)
        try:
            if os.path.getsize(p)>60_000_000: continue
            b=open(p,"rb").read()
        except: continue
        for m in pat.finditer(b):
            k=m.group().decode()
            loc=p.replace(ROOT,"")
            seen.setdefault((k,loc),0); seen[(k,loc)]+=1
for (k,loc),c in sorted(seen.items()):
    print("  %-16s %s  x%d"%(k,loc,c))
