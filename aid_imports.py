import struct
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
dyn,dstr=S[".dynsym"],secs[S[".dynsym"][6]]
und=[]
for i in range(dyn[5]//16):
    o=dyn[4]+i*16; n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,o)
    s=b[dstr[4]+n:dstr[4]+n+80].split(b"\x00")[0].decode("latin1")
    if s and shn==0: und.append(s)
print("未定义导入符号 %d 个\n"%len(und))
for k in ("CM_SEC","cert_","tkt_","Verify","crypto_","sb_SHA1","TLS","dlopen","dlsym","system","getFlexBit"):
    hit=sorted(set(x for x in und if k in x))
    if hit: print(f"[{k}] -> "+", ".join(hit))
print("\n=== DT_NEEDED ===")
dyns=S[".dynamic"]
for i in range(dyns[5]//8):
    tag,val=struct.unpack_from("<iI",b,dyns[4]+i*8)
    if tag==1:
        o=dstr[4]+val; print("  "+b[o:o+60].split(b"\x00")[0].decode())
    if tag==0: break
