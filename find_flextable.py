# -*- coding: utf-8 -*-
import os
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
pat=b"[SYS_FLEX_TABLE]"
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        p=os.path.join(dp,f)
        try:
            if os.path.getsize(p)>8_000_000: continue
            b=open(p,"rb").read()
        except: continue
        j=b.find(pat)
        if j>=0:
            print("%s  (%d B)"%(p.replace(ROOT,""),len(b)))
            seg=b[max(0,j-8):j+220].decode("latin1","replace")
            for ln in seg.split("\n")[:16]: print("     "+ln.rstrip())
            print()
