import struct
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
for name,v in [("MpkgFile",0x42334B20),("_devdomain.txt",0x42333FB1),("libezx-cmseccert.so",0x42334B00)]:
    pat=struct.pack("<I",v)
    idx=[];i=b.find(pat)
    while i>=0: idx.append(i); i=b.find(pat,i+1)
    print(f"{name} 0x{v:08X} 绝对指针出现 {len(idx)} 次: {[hex(x) for x in idx[:6]]}")
    # 近似指针：低 16 位一致
    lo=struct.pack("<H",v&0xFFFF)
    i=b.find(lo); n=0; samples=[]
    while i>=0 and n<200:
        if i+4<=len(b):
            w,=struct.unpack_from("<I",b,i)
            if abs(w-v)<0x2000: samples.append((i,w))
        i=b.find(lo,i+2); n+=1
    print(f"    近似（±0x2000）命中 {len(samples)}: {[(hex(a),hex(w)) for a,w in samples[:5]]}")
# 检查 .got 里是否有指向这些串的槽
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
g=S[".got"]
words=[(g[3]+i,struct.unpack_from("<I",b,g[4]+i)[0]) for i in range(0,g[5]-3,4)]
hits=[(a,w) for a,w in words if 0x42331cf8<=w<0x42331cf8+16612]
print(f".got 中指向 rodata 的字 {len(hits)}")
for a,w in hits[:10]:
    o=0x89cf8+(w-0x42331cf8); print(f"   0x{a:06X} -> 0x{w:06X} {b[o:o+50].split(chr(0).encode())[0]!r}")
