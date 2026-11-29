# -*- coding: utf-8 -*-
import struct,os,capstone
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
NEED="installERK7QStringN9AM_Global6DeviceE"
def scan(p):
    try: b=open(p,"rb").read()
    except: return
    if len(b)<52 or b[:4]!=b"\x7fELF" or struct.unpack_from("<H",b,0x10)[0]!=3: return
    e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
    secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
    sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1","ignore")
    S={nm(s[0]):s for s in secs if nm(s[0])}
    if ".dynsym" not in S or ".text" not in S: return
    d=S[".dynsym"]; ds=secs[d[6]]; plt=S.get(".plt"); relp=S.get(".rel.plt")
    cand={}
    for i in range(d[5]//16):
        n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,d[4]+i*16)
        s=b[ds[4]+n:ds[4]+n+140].split(b"\x00")[0].decode("latin1","ignore")
        if NEED in s and val: cand[val]=s
    if not cand: return
    if relp and plt:
        for i in range(relp[5]//8):
            info=struct.unpack_from("<I",b,relp[4]+i*8+4)[0]
            n=struct.unpack_from("<I",b,d[4]+(info>>8)*16)[0]
            s=b[ds[4]+n:ds[4]+n+140].split(b"\x00")[0].decode("latin1","ignore")
            if NEED in s: cand[plt[3]+20+i*12]="(plt)"+s
    txt=S[".text"]
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.skipdata=True
    hits=[]
    for i in md.disasm(b[txt[4]:txt[4]+txt[5]],txt[3]):
        if i.id and i.mnemonic in("bl","blx") and i.op_str.startswith("#"):
            t=int(i.op_str.lstrip("#"),0)
            if t in cand: hits.append((i.address,cand[t]))
    if hits:
        print(p.replace(ROOT,""))
        for a,t in hits: print("   call@0x%06X -> %s"%(a,t))
        # 打印调用点后 6 条
        for a,t in hits[:3]:
            for i2 in md.disasm(b[txt[4]+a-txt[3]:][:40],a+4):
                print("      0x%06X %-7s %s"%(i2.address,i2.mnemonic,i2.op_str))
        print()
for dp,dn,fn in os.walk(ROOT):
    for f in fn:
        p=os.path.join(dp,f)
        try:
            if os.path.getsize(p)>60_000_000: continue
        except: continue
        scan(p)
