# -*- coding: utf-8 -*-
import os,re
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
pat=re.compile(rb"(?i)(untrusted|trusted application|not signed|signature (?:is )?invalid|invalid signature)")
hits=0
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        p=os.path.join(dp,f)
        try:
            if os.path.getsize(p)>40_000_000: continue
            b=open(p,"rb").read()
        except: continue
        for m in pat.finditer(b):
            s=b[max(0,m.start()-40):m.start()+70].replace(b"\x00",b" ")
            print("%s  @0x%X  %s"%(p.replace(ROOT,""),m.start(),s.decode("latin1","replace").strip()))
            hits+=1
            if hits>40: raise SystemExit
