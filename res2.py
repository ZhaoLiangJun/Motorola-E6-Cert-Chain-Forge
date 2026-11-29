import struct
p=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\sc.resource"
b=open(p,"rb").read(); cnt,pool=struct.unpack_from("<HH",b,0)
ents=[];o=6
while o+6<=pool:
    ln,end=struct.unpack_from("<HI",b,o); ents.append((ln,end)); o+=6
tail=b[o:pool]
if len(tail)>=2: ents.append((struct.unpack_from("<H",tail,0)[0],len(b)))
print(f"count={cnt} pool=0x{pool:X} 表区结束=0x{o:X} 尾部={tail.hex()} 解出={len(ents)}")
prev=pool
for i,(ln,end) in enumerate(ents,1):
    blk=b[prev:end]; parts=blk.split(b"\x00")
    tag=parts[0].decode(); txt=parts[1].decode() if len(parts)>1 else ""
    print(f"  #{i:02d} 0x{prev:04X}-0x{end:04X} 实际{end-prev:>3}B 声明{ln:>3}B  {tag:<44} {txt}")
    prev=end
