# -*- coding: utf-8 -*-
import os,re
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\.policy"
for f in ("_certmgt_domain.txt","_devdomain.txt"):
    p=os.path.join(ROOT,f)
    b=open(p,"rb").read()
    print("="*20,f,len(b),"B","="*20)
    lines=b.decode("latin1").split("\n")
    for i,l in enumerate(lines):
        s=l.strip()
        if len(s)>120:
            print("%3d  <base64/长块 %d 字符>  %s…"%(i+1,len(s),s[:40]))
        else:
            print("%3d  %r"%(i+1,l))
    print()
