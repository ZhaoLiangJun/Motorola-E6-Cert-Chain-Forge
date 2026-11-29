import struct, capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_client.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[]
for i in range(sn):
    o=e_shoff+i*she; f=struct.unpack_from("<IIIIIIIIII",b,o); secs.append((f[0],f[1],f[3],f[4],f[5]))
shs=secs[ss]; nm=lambda x:b[shs[3]+x:shs[3]+x+50].split(b"\x00")[0].decode()
d={nm(s[0]):s for s in secs}
txt,ro=d[".text"],d[".rodata"]
code=b[txt[3]:txt[3]+txt[4]]
ro_end=ro[2]+ro[4]
# 所有字面池候选值（扫描全 text 的 u32，含非对齐的 armldr立即数）
words=set()
for off in range(0,len(code)-3,4):
    v,=struct.unpack_from("<I",code,off); words.add((v,txt[2]+off))
for mode,mn,pcoff in ((capstone.CS_MODE_ARM,0,8),(capstone.CS_MODE_THUMB,1,4)):
    md=capstone.Cs(capstone.CS_ARCH_ARM,mode); adds=[]
    for i in md.disasm(code,txt[2]):
        if i.mnemonic=="add" and "pc," in i.op_str: adds.append((i.address,i.op_str))
    print(f"--- {'ARM' if not mn else 'Thumb'} : {len(adds)} 条 add-pc 指令 ---")
    for a,ops in adds:
        for v,va in words:
            t=a+pcoff+v
            if ro[2]<=t<ro_end:
                s=b[ro[3]+(t-ro[2]):ro[3]+(t-ro[2])+60].split(b"\x00")[0].decode("latin1")
                print(f"   add@0x{a:05X} lit@0x{va:05X}=0x{v:X} -> 0x{t:05X} {s!r}   [{ops}]")
