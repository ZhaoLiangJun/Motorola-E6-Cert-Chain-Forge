import struct, capstone, collections
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
txt=S[".text"]; ro=S[".rodata"]
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
cnt=collections.Counter(); adr=[]
for ins in md.disasm(b[txt[4]:txt[4]+txt[5]],txt[3]):
    cnt[ins.mnemonic]+=1
    if ins.mnemonic in ("adr","adrl"):
        adr.append((ins.address,ins.op_str))
print("top mnemonics:",cnt.most_common(12))
print("adr 数量:",len(adr))
for a,op in adr[:6]: print(f"  0x{a:06X} adr {op}")
# 检查 什么样的指令把字符串地址造出来：找引用了 0x42334B20(MpkgFile) 附近区域的任何指令
print("\n=== 搜索 adr 目标落在 rodata 的样本 ===")
n=0
for a,op in adr:
    try:
        tgt=int(op.split(",")[1].strip().lstrip("#"),0)
    except Exception: continue
    if ro[3]<=tgt<ro[3]+ro[5]:
        o=ro[4]+tgt-ro[3]; s=b[o:o+60].split(b"\x00")[0]
        print(f"  0x{a:06X} -> 0x{tgt:06X} {s[:50]!r}"); n+=1
        if n>15: break
print("rodata 命中 adr =",n)
