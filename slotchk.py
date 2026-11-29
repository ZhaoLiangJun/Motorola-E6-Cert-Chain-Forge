import struct
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
got,rel=S[".got"],S[".rel.dyn"]
slot=0x4233F9B0
o=got[4]+slot-got[3]
print("slot offset in .got = 0x%X"%o)
w,=struct.unpack_from("<I",b,o)
print("raw word = 0x%08X"%w)
for k in range(rel[5]//8):
    r_off,r_info=struct.unpack_from("<II",b,rel[4]+k*8)
    if r_off==slot: print("rel.dyn entry: type=%d sym=%d  (R_ARM_RELATIVE 时 r_off 即真实地址占位)"%(r_info&0xFF,r_info>>8))
# prelink undo 目录：通常包含原值
print("r_offset 命中数:",sum(1 for k in range(rel[5]//8) if struct.unpack_from("<I",b,rel[4]+k*8)[0]==slot))
