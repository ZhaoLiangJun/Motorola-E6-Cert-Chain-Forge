import struct, capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
txt=S[".text"]
# 统计 .text 中落在 rodata/data 区间内的 4 字节字（可能是指针字面池）
ro=S[".rodata"]; da=S[".data"]
lo=min(ro[3],da[3]); hi=max(ro[3]+ro[5],da[3]+da[5])
words=[]
for off in range(txt[4],txt[4]+txt[5],4):
    w,=struct.unpack_from("<I",b,off)
    if lo<=w<hi: words.append((txt[3]+(off-txt[4]),w))
print(f".text 内指向数据段的字面字数量 = {len(words)}")
for a,w in words[:20]:
    o=ro[4]+w-ro[3] if ro[3]<=w<ro[3]+ro[5] else None
    s=b[o:o+60].split(b'\x00')[0] if o is not None else b''
    print(f"  0x{a:06X} -> 0x{w:06X}  {s[:50]!r}")
