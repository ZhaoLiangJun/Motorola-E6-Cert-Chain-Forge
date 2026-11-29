# -*- coding: utf-8 -*-
import os
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
for name,off in (("CG18.smg",0xF2),("RDL1.smg",0x1F8DA)):
    p=os.path.join(ROOT,name); b=open(p,"rb").read()
    print("== %s @0x%X  (file %d B) =="%(name,off,len(b)))
    s=max(0,off-0x140); e=min(len(b),off+0x120)
    for i in range(s,e,16):
        print("  %06X  %s"%(i," ".join("%02X"%x for x in b[i:i+16])))
    print()
