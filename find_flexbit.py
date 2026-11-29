# -*- coding: utf-8 -*-
import struct,os
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
NEEDLE=b"_ZN13SETUP_Utility10getFlexBit"
def scan(p):
    try: b=open(p,"rb").read()
    except: return None
    if len(b)<52 or b[:4]!=b"\x7fELF": return None
    if struct.unpack_from("<H",b,0x10)[0]!=3: return None
    e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
    secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
    sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1","ignore")
    S={nm(s[0]):s for s in secs if nm(s[0])}
    if ".dynsym" not in S: return None
    d=S[".dynsym"]; ds=secs[d[6]]
    out=[]
    for i in range(d[5]//16):
        n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,d[4]+i*16)
        s=b[ds[4]+n:ds[4]+n+130].split(b"\x00")[0]
        if s.startswith(NEEDLE): out.append((val,sz,shn,s.decode("latin1","ignore")))
    return out
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        p=os.path.join(dp,f)
        try:
            if os.path.getsize(p)>60_000_000: continue
        except: continue
        r=scan(p)
        if r:
            for val,sz,shn,s in r:
                print(f"{p.replace(ROOT,'')}\n   val=0x{val:06X} size={sz} shn={shn} {'定义' if shn else '导入'} {s}")
