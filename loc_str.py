import struct
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\ezx\lib\libezxaid.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20); she,sn,ss=struct.unpack_from("<HHH",b,0x2E)
secs=[struct.unpack_from("<IIIIIIIIII",b,e_shoff+i*she) for i in range(sn)]
sh=secs[ss]; nm=lambda x:b[sh[4]+x:sh[4]+x+60].split(b"\x00")[0].decode()
S={nm(s[0]):s for s in secs}
def which(off):
    for k,s in S.items():
        if s[1]!=8 and s[4]<=off<s[4]+s[5]: return f"{k} (vaddr 0x{s[3]+off-s[4]:06X})"
    return "?"
for t in (b"libezx-cmseccert.so", b"CM_SEC_VerifyFileSignatureByPathGetAllow", b"CM_SEC_", b"dlopen"):
    print(f"\n=== {t.decode()} ===")
    i=0; n=0
    while True:
        j=b.find(t,i)
        if j<0: break
        print(f"  file off 0x{j:X} -> {which(j)}")
        i=j+1; n+=1
        if n>8: break
    if n==0: print("  (无)")
print("\n.gnu.libstr 内容:")
gl=S.get(".gnu.libstr")
if gl: print("  "+b[gl[4]:gl[4]+gl[5]].decode("latin1").replace("\x00"," | "))
