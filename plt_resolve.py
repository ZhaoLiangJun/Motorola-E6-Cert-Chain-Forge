import struct,capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Noloock".replace("Noloock","Nolock")+r"_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
got,reldyn,txt=S[".got"],S[".rel.dyn"],S[".text"]
def sec_of(a):
    for k,s in S.items():
        if s[1]!=8 and s[3]<=a<s[3]+s[5]: return k,s
    return None,None
def word(a):
    k,s=sec_of(a)
    return struct.unpack_from("<I",b,s[4]+a-s[3])[0] if s else None
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
print("PLT stub @0x422C14AC:")
regs={}
for i in md.disasm(b[txt[4]+0x422C14AC-txt[3]:][:24],0x422C14AC):
    print(f"  0x{i.address:06X}: {i.mnemonic:<6} {i.op_str}")
    if i.mnemonic=="add" and ", pc," in i.op_str:
        dst=i.op_str.split(",")[0].strip(); src=i.op_str.split(",")[2].strip()
        if src in regs: regs[dst]=i.address+8+regs[src]
    if i.mnemonic=="ldr" and "[pc," in i.op_str:
        dst=i.op_str.split(",")[0].strip(); imm=int(i.op_str.split("#")[1].rstrip("]").strip(),0)
        v=word(i.address+8+imm)
        if v is not None: regs[dst]=v
    if i.mnemonic=="ldr" and i.op_str.startswith("pc,"):
        base=i.op_str.split("[")[1].split(",")[0].strip(); off=int(i.op_str.split("#")[1].rstrip("]!").strip(),0)
        slot=regs.get(base)
        if slot: 
            print(f"     -> GOT slot = 0x{slot+off:06X}")
            # 从 .rel.dyn 找 R_ARM_RELATIVE addend
            for k in range(reldyn[5]//8):
                r_off,r_info=struct.unpack_from("<II",b,reldyn[4]+k*8)
                if r_info&0xFF==23 and r_off==slot+off:
                    print(f"     -> rel.dyn addend = 0x{r_off:08X} (R_ARM_RELATIVE)")
                    break
            print(f"     -> .got 现值 = 0x{word(slot+off):08X}")
