import struct
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
dyn=S[".dynsym"]; dstr=secs[dyn[6]]
print("dynsym count:",dyn[5]//16,"dynstr:",dstr[3],dstr[4],dstr[5])
found=[]
for i in range(dyn[5]//16):
    o=dyn[4]+i*16
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,o)
    s=b[dstr[4]+n:dstr[4]+n+80].split(b"\x00")[0].decode("latin1")
    if "Security" in s or "verifySecurity" in s:
        found.append((val,sz,info&0xF,s))
print("hits:",len(found))
for a,sz,t,s in sorted(found): print(f"  0x{a:06X} {sz:5}B type={t} {s}")
