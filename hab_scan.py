# -*- coding: utf-8 -*-
import os,re,base64,subprocess,sys
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
print("== 1) 全盘字面搜索 'HAB CA' ==")
n=0
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        p=os.path.join(dp,f)
        try:
            if os.path.getsize(p)>60_000_000: continue
            b=open(p,"rb").read()
        except: continue
        for m in re.finditer(rb"HAB ?CA|HABCA",b):
            s=b[max(0,m.start()-60):m.start()+80].replace(b"\x00",b" ")
            print("  %s  @0x%X  %s"%(p.replace(ROOT,""),m.start(),s.decode("latin1","replace").strip()))
            n+=1
            if n>30: break
print("  命中总数（截断前）:",n)
print()
print("== 2) 全盘 PEM 证书块 ==")
pem=re.compile(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",re.S)
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        p=os.path.join(dp,f)
        try:
            b=open(p,"rb").read()
        except: continue
        for m in pem.finditer(b):
            print("  %s @0x%X  %d B base64"%(p.replace(ROOT,""),m.start(),m.end()-m.start()))
print()
print("== 3) .cer/.crt/.der 独立文件 ==")
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        if f.lower().endswith((".cer",".crt",".der")):
            p=os.path.join(dp,f); print("  %s  %d B"%(p.replace(ROOT,""),os.path.getsize(p)))
