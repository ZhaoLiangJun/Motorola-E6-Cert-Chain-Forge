# -*- coding: utf-8 -*-
import struct,sys
def syms(P):
    b=open(P,"rb").read()
    e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
    secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
    sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1","ignore")
    S={nm(s[0]):s for s in secs if nm(s[0])}
    d=S[".dynsym"]; ds=secs[d[6]]; out=[]
    for i in range(d[5]//16):
        n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,d[4]+i*16)
        s=b[ds[4]+n:ds[4]+n+160].split(b"\x00")[0].decode("latin1","ignore")
        if s and val: out.append((val,sz,shn,s))
    return out
lib=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib"
print("== libezx-cmseccert ==")
for val,sz,shn,s in sorted(syms(lib+r"\libezx-cmseccert.so")):
    if any(k in s for k in ("CM_SEC_Suite","CertPath","Domain","VerifyFileSignature","getAllow")):
        print("  0x%06X %5dB %s"%(val,sz,s))
print("\n== libezxaid J2ME_SEC ==")
for val,sz,shn,s in sorted(syms(lib+r"\libezxaid.so.1.0.0")):
    if "J2ME_SEC" in s: print("  0x%06X %5dB %s"%(val,sz,s))
