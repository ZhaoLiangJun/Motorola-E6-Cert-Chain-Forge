import struct,capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
dyn,dstr,txt,plt,relp=S[".dynsym"],secs[S[".dynsym"][6]],S[".text"],S[".plt"],S[".rel.plt"]
# PLT 表：由 .rel.plt 顺序生成，plt 前两项为保留
pm={}
for i in range(relp[5]//8):
    info=struct.unpack_from("<I",b,relp[4]+i*8+4)[0]
    n=struct.unpack_from("<I",b,dyn[4]+(info>>8)*16)[0]
    pm[plt[3]+20+i*12]=b[dstr[4]+n:dstr[4]+n+70].split(b"\x00")[0].decode("latin1")
syms={}
for i in range(dyn[5]//16):
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,dyn[4]+i*16)
    s=b[dstr[4]+n:dstr[4]+n+90].split(b"\x00")[0].decode("latin1")
    if s and val and (info&0xF)==2: syms[val]=(s,sz)
ordered=sorted(syms)
def owner(a):
    lo,hi=0,len(ordered)-1; best=None
    while lo<=hi:
        mid=(lo+hi)//2
        if ordered[mid]<=a: best=ordered[mid]; lo=mid+1
        else: hi=mid-1
    if best is None: return "?"
    nm2,sz=syms[best]
    return f"{nm2} @0x{best:06X} (+0x{a-best:X})" if a-best<=sz+64 else f"{nm2} @0x{best:06X} (+0x{a-best:X} 越界)"
targets={k:v for k,v in pm.items() if any(t in v for t in ("tkt_CheckCertificateSignature","cert_ParseCertificate","crypto_RSAPublicDecrypt","sb_SHA1","tkt_ExtractDN","cert_GetCertValidityDates","tkt_ExtractCertificatePublicKey","dlopen","dlsym"))}
print("关注的 PLT 入口:")
for k,v in sorted(targets.items()): print(f"  0x{k:06X}  {v}")
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.skipdata=True
data=b[txt[4]:txt[4]+txt[5]]
print("\n调用点:")
for i in md.disasm(data,txt[3]):
    if i.id!=0 and i.mnemonic in ("bl","blx","b") and i.op_str.startswith("#"):
        t=int(i.op_str.lstrip("#"),0)
        if t in targets:
            print(f"  0x{i.address:06X} -> {targets[t]:<32} in {owner(i.address)}")
