import struct,capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
dyn,dstr,txt,plt,relp=S[".dynsym"],secs[S[".dynsym"][6]],S[".text"],S[".plt"],S[".rel.plt"]
name_of={}
for i in range(dyn[5]//16):
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,dyn[4]+i*16)
    s=b[dstr[4]+n:dstr[4]+n+95].split(b"\x00")[0].decode("latin1")
    if s and val: name_of.setdefault(val,(s,sz))
for i in range(relp[5]//8):
    info=struct.unpack_from("<I",b,relp[4]+i*8+4)[0]
    n=struct.unpack_from("<I",b,dyn[4]+(info>>8)*16)[0]
    name_of.setdefault(plt[3]+20+i*12,(b[dstr[4]+n:dstr[4]+n+95].split(b"\x00")[0].decode("latin1"),-1))
ordered=sorted(name_of)
def owner(a):
    lo,hi=0,len(ordered)-1; best=None
    while lo<=hi:
        mid=(lo+hi)//2
        if ordered[mid]<=a: best=ordered[mid]; lo=mid+1
        else: hi=mid-1
    if best is None: return "?"
    s2,sz=name_of[best]
    return f"{s2}@0x{best:06X}+0x{a-best:X}"
KEY=("verifyPath","J2ME_SEC_SHA1","genPathname","VerifyRootCert","J2ME_SEC_Domain::getRootCert","isValidForDomain","J2ME_SEC_Signature6verify","J2ME_SEC_Domain12","AM_SecurityManager","verifySecurity")
tgt={a:name_of[a][0] for a in name_of if any(k in name_of[a][0] for k in KEY)}
print("=== 目标函数 ===")
for a,n2 in sorted(tgt.items()): print(f"  0x{a:06X} {n2}")
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.skipdata=True
print("\n=== 调用点 ===")
for i in md.disasm(b[txt[4]:txt[4]+txt[5]],txt[3]):
    if i.id!=0 and i.mnemonic in("bl","blx") and i.op_str.startswith("#"):
        t=int(i.op_str.lstrip("#"),0)
        if t in tgt: print(f"  0x{i.address:06X} -> {tgt[t][:62]:<62} | {owner(i.address)}")
