import struct,capstone,sys
P=sys.argv[1]; start=int(sys.argv[2],0); end=int(sys.argv[3],0)
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode("latin1")
S={nm(s[0]):s for s in secs}
dyn,dstr=S[".dynsym"],secs[S[".dynsym"][6]]
relp=S.get(".rel.plt")
names={}
for i in range(dyn[5]//16):
    n,val,sz,info,oth,shn=struct.unpack_from("<IIIBBH",b,dyn[4]+i*16)
    s=b[dstr[4]+n:dstr[4]+n+120].split(b"\x00")[0].decode("latin1")
    if s and val: names.setdefault(val,s)
if relp:
    plt=S[".plt"]
    for i in range(relp[5]//8):
        info=struct.unpack_from("<I",b,relp[4]+i*8+4)[0]
        n=struct.unpack_from("<I",b,dyn[4]+(info>>8)*16)[0]
        names.setdefault(plt[3]+20+i*12,"(plt)"+b[dstr[4]+n:dstr[4]+n+110].split(b"\x00")[0].decode("latin1"))
def sec_at(a):
    for k,s in S.items():
        if s[1]&2 and s[3]<=a<s[3]+s[5]: return k,s
    return None,None
def str_at(a,ln=110):
    k,s=sec_at(a)
    if k not in (".rodata",".data",".dynstr"): return None
    o=s[4]+a-s[3]; t=b[o:o+ln].split(b"\x00")[0]
    if len(t)>=2 and all(32<=c<127 for c in t): return t.decode("latin1")
    return None
def word(a):
    k,s=sec_at(a)
    return struct.unpack_from("<I",b,s[4]+a-s[3])[0] if s else None
md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_ARM); md.skipdata=True
data=b[S[".text"][4]+start-S[".text"][3]:]
regs={}
for i in md.disasm(data[:end-start],start):
    if i.id==0: continue
    m,op=i.mnemonic,i.op_str; ex=""
    if m in("bl","blx","b","blx") and op.startswith("#"):
        t=int(op.lstrip("#"),0)
        ex="   -> "+(names.get(t) or "0x%06X"%t)
    if m=="ldr" and "[pc," in op:
        dst=op.split(",")[0].strip(); imm=int(op.split("#")[1].rstrip("]").strip(),0)
        la=i.address+8+imm; v=word(la)
        if v is not None:
            regs[dst]=v
            s2=str_at(v)
            if s2: ex='   ; "%s"'%s2
            elif v!=0: ex="   ; =0x%08X"%v
    if m=="ldr" and "[" in op and "pc" not in op:
        try:
            dst=op.split(",")[0].strip(); inner=op.split("[")[1].rstrip("]"); parts=[x.strip() for x in inner.split(",")]
            base=parts[0]; off=parts[1] if len(parts)>1 else "#0"
            rb=regs.get(base)
            if rb and off.startswith("#"):
                slot=rb+int(off.lstrip("#").rstrip("!"),0)
                s2=str_at(slot)
                if s2: ex='   ; "%s"'%s2
                w=word(slot)
                nmx=names.get(slot)
                if nmx: ex+="   <%s>"%nmx
                elif w and str_at(w): ex+='   -> "%s"'%str_at(w)
        except: pass
    if m=="add" and ", pc," in op:
        try:
            dst=op.split(",")[0].strip(); src=op.split(",")[2].strip()
            if src in regs: inst=regs[src]+i.address+8; regs[dst]=inst; ex="   ; =0x%08X"%inst
        except: pass
    print(f"  0x{i.address:06X}: {m:<8} {op}{ex}")
