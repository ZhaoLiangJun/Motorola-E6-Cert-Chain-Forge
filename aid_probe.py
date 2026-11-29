import struct, capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
txt=S[".text"]; ro=S[".rodata"] if ".rodata" in S else None
print("sections:",{k:(hex(v[3]),hex(v[4]),v[5]) for k,v in S.items() if k in (".text",".rodata",".data",".plt",".got")})
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
# 找前 30 个 ldr pc + add pc 组合
code=b[txt[4]:txt[4]+txt[5]]
regs={}; n=0
for ins in md.disasm(code,txt[3]):
    m,op=ins.mnemonic,ins.op_str
    if m=="ldr" and "[pc," in op:
        try:
            r=op.split(",")[0].strip(); imm=int(op.split("#")[1].rstrip("]").strip(),0)
            la=ins.address+8+imm
            v,=struct.unpack_from("<I",b,txt[4]+la-txt[3])
            regs[r]=v
            if n<0: pass
        except Exception as e: pass
        continue
    if m=="add" and "pc," in op and op.startswith("r"):
        try:
            src=op.split(",")[2].strip()
            if src in regs:
                v=regs[src]; tgt=ins.address+8+v
                # 判断落点
                loc=None
                for k,s in S.items():
                    if s[3]<=tgt<s[3]+s[5]: loc=k
                print(f"  0x{ins.address:06X} {m} {op:<18} lit=0x{v:08X} -> 0x{tgt:08X} [{loc}]")
                n+=1
                if n>=26: break
        except Exception: pass
