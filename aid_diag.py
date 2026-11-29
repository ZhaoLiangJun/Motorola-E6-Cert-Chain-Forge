import struct,capstone,collections
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
txt=S[".text"]
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.skipdata=True
pc_ldr=[];pc_add=[];c=collections.Counter()
for ins in md.disasm(b[txt[4]:txt[4]+txt[5]],txt[3]):
    if ins.id==0: c["<data>"]+=1; continue
    m,op=ins.mnemonic,ins.op_str
    if "[pc" in op: pc_ldr.append((ins.address,m,op))
    if ", pc" in op: pc_add.append((ins.address,m,op))
print("含 [pc 的指令:",len(pc_ldr))
for x in pc_ldr[:12]: print("   0x%06X %s %s"%x)
print("含 ', pc' 的指令:",len(pc_add))
for x in pc_add[:12]: print("   0x%06X %s %s"%x)
print("最常见助记符:",c.most_common(10))
