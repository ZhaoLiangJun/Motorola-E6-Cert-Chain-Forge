# -*- coding: utf-8 -*-
import struct,os,sys
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
NEEDLE=b"_ZN18AM_SecurityManager23verifySecurityByInstall"
def parse(p):
    try: b=open(p,"rb").read()
    except: return None
    if len(b)<52 or b[:4]!=b"\x7fELF": return None
    if struct.unpack_from("<H",b,0x10)[0]!=3: return None
    e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
    secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
    sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1","ignore")
    S={nm(s[0]):s for s in secs}
    if ".dynsym" not in S: return None
    d=S[".dynsym"]; ds=secs[d[6]]
    out=[]
    for i in range(d[5]//16):
        n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,d[4]+i*16)
        s=b[ds[4]+n:ds[4]+n+120].split(b"\x00")[0]
        if s.startswith(NEEDLE) or b"AM_SecurityManager" in s:
            out.append((val,sz,info&0xF,shn,s.decode("latin1","ignore")))
    return out
hits=[]
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        p=os.path.join(dp,f)
        try:
            if os.path.getsize(p)>60_000_000: continue
        except: continue
        r=parse(p)
        if r:
            for val,sz,t,shn,s in r:
                hits.append((p,val,sz,t,shn,s))
print("命中 %d 条\n"%len(hits))
for p,val,sz,t,shn,s in hits:
    tag="定义" if shn!=0 and val!=0 else ("导入" if shn==0 else "值为0")
    print(f"  {p.replace(ROOT,'')}\n    val=0x{val:06X} size={sz} type={t} shn={shn} [{tag}] {s}")
