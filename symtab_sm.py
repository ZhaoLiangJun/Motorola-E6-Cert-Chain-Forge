import struct
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
print("节:",list(S.keys()))
if ".symtab" in S:
    st=S[".symtab"]; strs=secs[st[6]]
    print("symtab 条目:",st[5]//16)
    for i in range(st[5]//16):
        o=st[4]+i*16; n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,o)
        s=b[strs[4]+n:strs[4]+n+90].split(b"\x00")[0].decode("latin1")
        if "SecurityManager" in s or "verifySecurityByInstall" in s:
            print(f"  0x{val:06X} {sz:5}B type={info&0xF} shn={shn} {s}")
