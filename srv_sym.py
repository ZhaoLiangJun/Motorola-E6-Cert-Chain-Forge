import struct
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\SYSqtapp\security\sc\sc_server"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[]
for i in range(sn):
    o=e_shoff+i*she; secs.append(struct.unpack_from("<IIIIIIIIII",b,o))
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+50].split(b"\x00")[0].decode()
d={nm(s[0]):s for s in secs}
ds=d[".dynsym"]; dstr=secs[ds[6]]
print("=== sc_server 导入/导出符号 ===")
for i in range(ds[5]//16):
    o=ds[4]+i*16
    n,val,sz,info,oth,shndx=struct.unpack_from("<IIIBBH",b,o)
    s=b[dstr[4]+n:dstr[4]+n+60].split(b"\x00")[0].decode("latin1")
    if s: print(f"  {s:<28} addr=0x{val:05X} type={info&0xF} bind={info>>4}")
print("\n=== .gnu.liblist / .gnu.conflict 字符串 ===")
for k in (".gnu.liblist",".gnu.conflict",".dynstr"):
    if k in d:
        s=d[k]; raw=b[s[4]:s[4]+s[5]]
        cur=[]
        for x in raw:
            if 32<=x<=126: cur.append(chr(x))
            else:
                if len(cur)>=4: print(f"  [{k}] {''.join(cur)}")
                cur=[]
