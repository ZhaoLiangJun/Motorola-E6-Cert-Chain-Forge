import struct,capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezx-cmseccert.so"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1","ignore")
S={nm(s[0]):s for s in secs if nm(s[0])}
print("大小 %d B；节: %s"%(len(b),", ".join(sorted(S.keys()))))
for k in (".text",".rodata",".data",".got"):
    if k in S: print(f"  {k}: addr=0x{S[k][3]:06X} off=0x{S[k][4]:X} size=0x{S[k][5]:X}")
d=S[".dynsym"]; ds=secs[d[6]]
print("\n== 导出 CM_SEC_* 及域解析相关函数 ==")
for i in range(d[5]//16):
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,d[4]+i*16)
    s=b[ds[4]+n:ds[4]+n+120].split(b"\x00")[0].decode("latin1","ignore")
    if s and val and (info&0xF)==2: print(f"  0x{val:06X} {sz:5}B  {s}")
print("\n== .rodata 策略相关字符串 ==")
ro=S[".rodata"]
for ch in b[ro[4]:ro[4]+ro[5]].split(b"\x00"):
    if 3<len(ch)<120:
        try: t=ch.decode("latin1")
        except: continue
        if any(k in t for k in ("domain","policy","allowinstall","rootcert","securesetup","certmgt","hmac","timestamp","Motorola","Manufacturer","Operator","Third","EzX","cer","sig")):
            print("  "+t)
