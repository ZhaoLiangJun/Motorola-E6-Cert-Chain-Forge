import struct,capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1","ignore")
S={nm(s[0]):s for s in secs if nm(s[0])}
dyn,dstr,txt,plt,relp=S[".dynsym"],secs[S[".dynsym"][6]],S[".text"],S[".plt"],S[".rel.plt"]
names={}
for i in range(dyn[5]//16):
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,dyn[4]+i*16)
    s=b[dstr[4]+n:dstr[4]+n+130].split(b"\x00")[0].decode("latin1","ignore")
    if s and val: names.setdefault(val,s)
for i in range(relp[5]//8):
    info=struct.unpack_from("<I",b,relp[4]+i*8+4)[0]
    n=struct.unpack_from("<I",b,dyn[4]+(info>>8)*16)[0]
    names.setdefault(plt[3]+20+i*12,"(plt)"+b[dstr[4]+n:dstr[4]+n+120].split(b"\x00")[0].decode("latin1","ignore"))
fids=[a for a,n2 in names.items() if "10getFlexBit" in n2]
print("getFlexBit PLT: "+", ".join("0x%06X"%a for a in fids))
ordered=sorted(names)
def owner(a):
    lo,hi=0,len(ordered)-1;best=None
    while lo<=hi:
        mid=(lo+hi)//2
        if ordered[mid]<=a: best=ordered[mid]; lo=mid+1
        else: hi=mid-1
    return "%s@0x%06X"%(names[best],best) if best else "?"
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.skipdata=True
prev=[]
print("\n== 所有 getFlexBit 调用（前一条 mov r1,#id）==")
for i in md.disasm(b[txt[4]:txt[4]+txt[5]],txt[3]):
    if i.id and i.mnemonic in("bl","blx") and i.op_str.startswith("#") and int(i.op_str.lstrip("#"),0) in fids:
        fidop="?"
        for p in reversed(prev[-6:]):
            if p.mnemonic=="mov" and p.op_str.startswith("r1,"): fidop=p.op_str; break
        print("  0x%06X %-12s | %s"%(i.address,fidop,owner(i.address)))
    if i.id: prev.append(i)
