import struct,capstone,sys
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxam.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1")
S={nm(s[0]):s for s in secs}
dyn,dstr,txt=S[".dynsym"],secs[S[".dynsym"][6]],S[".text"]
names={}
for i in range(dyn[5]//16):
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,dyn[4]+i*16)
    s=b[dstr[4]+n:dstr[4]+n+130].split(b"\x00")[0].decode("latin1")
    if s and val: names.setdefault(val,s)
plt=S[".plt"]; relp=S[".rel.plt"]
for i in range(relp[5]//8):
    info=struct.unpack_from("<I",b,relp[4]+i*8+4)[0]
    n=struct.unpack_from("<I",b,dyn[4]+(info>>8)*16)[0]
    names.setdefault(plt[3]+20+i*12,"(plt)"+b[dstr[4]+n:dstr[4]+n+120].split(b"\x00")[0].decode("latin1"))
ordered=sorted(names)
def owner(a):
    lo,hi=0,len(ordered)-1; best=None
    while lo<=hi:
        mid=(lo+hi)//2
        if ordered[mid]<=a: best=ordered[mid]; lo=mid+1
        else: hi=mid-1
    return names[best]+f"(+0x{a-best:X})" if best else "?"
# 目标：CM_SEC 调用点
tgt={a:n2 for a,n2 in names.items() if "CM_SEC" in n2}
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.skipdata=True
print("== CM_SEC_* PLT 入口 ==")
for a,n2 in sorted(tgt.items()): print("  0x%06X %s"%(a,n2))
print("\n== 调用点 ==")
for i in md.disasm(b[txt[4]:txt[4]+txt[5]],txt[3]):
    if i.id!=0 and i.mnemonic in("bl","blx") and i.op_str.startswith("#"):
        t=int(i.op_str.lstrip("#"),0)
        if t in tgt: print("  0x%06X -> %-56s | %s"%(i.address,tgt[t][:56],owner(i.address)))
# 字符串所在的 .rodata 地址
ro=S[".rodata"]; data=b[ro[4]:ro[4]+ro[5]]
def straddr(s):
    j=data.find(s)
    return ro[3]+j if j>=0 else None
print("\n== 签名格式串地址 ==")
for s in (b"EzXApp-Exec-RSA-SHA1",b"EzXApp-Certificate-"):
    a=straddr(s); print("  %s -> 0x%08X"%(s.decode(),a) if a else "  (未找到)")
    if a:
        for k,s2 in S.items():
            if s2[1]&2 and s2[3]<=a<s2[3]+s2[5] and k!=".text": pass
        slots=[]
        for k,s2 in S.items():
            if s2[1]&2 and s2[3]<=a<s2[3]+s2[5] and s2[1]&4==0:
                o=s2[4]
                for i2 in range(0,s2[5]-3,4):
                    if struct.unpack_from("<I",b,o+i2)[0]==a: slots.append((k,s2[3]+i2))
        print("   引用该地址的数据槽: "+(", ".join("%s@0x%X"%(k,v) for k,v in slots[:8]) or "无"))
