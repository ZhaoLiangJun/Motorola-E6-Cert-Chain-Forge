import struct, capstone
P=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\lib\libsc_client.so.1.0.0"
b=open(P,"rb").read()
e_shoff,=struct.unpack_from("<I",b,0x20)
sh_ent,sh_num,sh_str=struct.unpack_from("<HHH",b,0x2E)
secs=[]
for i in range(sh_num):
    o=e_shoff+i*sh_ent; f=struct.unpack_from("<IIIIIIIIII",b,o)
    secs.append((f[0],f[1],f[3],f[4],f[5]))
shs=secs[sh_str]
def nm(x): return b[shs[3]+x:shs[3]+x+50].split(b"\x00")[0].decode()
d={nm(s[0]):s for s in secs}
txt,ro,got=d[".text"],d[".rodata"],d[".got"]
print("text",[hex(x) for x in txt[2:5]],"rodata",[hex(x) for x in ro[2:5]],"got",hex(got[2]))
# 打印 rodata 内容
o=ro[3]; print("rodata:", b[o:o+ro[4]])
# 扫描所有字面池字，找出三种可能基址下落在 rodata 的值
hits=[]
for off in range(txt[3], txt[3]+txt[4]-3, 4):
    A=txt[2]+(off-txt[3]); V,=struct.unpack_from("<I",b,off)
    if V==0: continue
    for base_name,base in (("abs",0),("got",got[2])):
        t=base+V
        if ro[2]<=t<ro[2]+ro[4]:
            s=b[ro[3]+(t-ro[2]):ro[3]+(t-ro[2])+80].split(b"\x00")[0].decode("latin1")
            hits.append((A,base_name,t,s)); print(f"  pool 0x{A:05X} V=0x{V:08X} {base_name} -> 0x{t:05X} {s!r}")
    # 也试试 pc 相对: 加在 add 指令处
print("hits",len(hits))
