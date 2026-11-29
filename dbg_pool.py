import struct,capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxam.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1")
S={nm(s[0]):s for s in secs}
for k in (".text",".rodata",".data",".got",".plt"):
    if k in S: print(f"{k}: addr=0x{S[k][3]:06X} off=0x{S[k][4]:X} size=0x{S[k][5]:X} flags={S[k][1]:#x}")
txt=S[".text"]
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
for i in md.disasm(b[txt[4]+0x41B0FCC0-txt[3]:][:40],0x41B0FCC0):
    print(f"0x{i.address:06X}: {i.mnemonic:<6} {i.op_str}")
    if i.mnemonic=="ldr" and "[pc," in i.op_str:
        imm=int(i.op_str.split("#")[1].rstrip("]").strip(),0)
        la=i.address+8+imm
        print(f"     pool@0x{la:06X} -> ")
        # 找所属节
        for k,s in S.items():
            if s[1]&2 and s[3]<=la<s[3]+s[5]:
                v=struct.unpack_from("<I",b,s[4]+la-s[3])[0]
                print(f"       [{k}] 0x{la:06X} = 0x{v:08X}")
                break
        else:
            print("       不在任何节内")
