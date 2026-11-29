import struct, capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_util.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,0x20+0) and struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
txt,ro,dyn= S[".text"],S[".rodata"],S[".dynsym"]
dstr=secs[dyn[6]]
plt=S[".plt"];rel=S[".rel.plt"];pm={}
for i in range(rel[5]//8):
    info,=struct.unpack_from("<I",b,rel[4]+i*8+4)[0],
    n=struct.unpack_from("<I",b,dyn[4]+(info>>8)*16)[0]
    pm[plt[3]+20+i*12]=b[dstr[4]+n:dstr[4]+n+50].split(b"\x00")[0].decode()
def rostr(a):
    if ro[3]<=a<ro[3]+ro[5]:
        o=ro[4]+a-ro[3]; return b[o:o+80].split(b"\x00")[0].decode("latin1")
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM)
start,size=0x42B42728,544
code=b[txt[4]+start-txt[3]:][:size]
print("=== sc_util_get_private_key ===")
for i in md.disasm(code,start):
    ex=""
    if i.mnemonic in("bl","b","blx"):
        try:
            t=int(i.op_str.replace("#",""),0); ex=f"   <{pm.get(t,'0x%05X'%t)}>"
        except: pass
    if "ldr" in i.mnemonic and "pc," in i.op_str:
        try:
            imm=int(i.op_str.split("#")[-1].rstrip("]").strip(),0)
            la=i.address+8+imm; v,=struct.unpack_from("<I",b,txt[4]+la-txt[3])
            ex=f"   ; [0x{la:05X}]=0x{v:08X}"; s=rostr(la+v)
            if s: ex+=f' "{s}"'
        except: pass
    print(f"  0x{i.address:05X}: {i.mnemonic:<7} {i.op_str}{ex}")
