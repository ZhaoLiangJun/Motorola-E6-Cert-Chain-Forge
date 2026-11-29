# -*- coding: utf-8 -*-
import os,importlib.util,tempfile
ROOT=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
spec=importlib.util.spec_from_file_location("C","cg37_certs.py"); C=importlib.util.module_from_spec(spec); spec.loader.exec_module(C)
def der_len(b,o):
    l=b[o]
    if l<0x80: return l,o+1
    n=l&0x7f; return int.from_bytes(b[o+1:o+1+n],"big"),o+1+n
tmp=os.path.join(tempfile.gettempdir(),"x.der")
def parse(der):
    open(tmp,"wb").write(der)
    try: return C.cert(tmp)
    except Exception as e: return None
for name in ("CG18.smg","RDL1.smg"):
    p=os.path.join(ROOT,name); b=open(p,"rb").read()
    print("== %s (%d B) =="%(name,len(b)))
    o=0; shown=0
    while True:
        o=b.find(b"\x30\x82",o)
        if o<0: break
        try:
            ln,q=der_len(b,o)
            if 600<ln+q<2200:
                d=parse(b[o:o+ln+q])
                if d and d.get("sub"):
                    print("  @0x%X  %dB"%(o,ln+q))
                    for k in ("sub","iss","ser","val","bits","size"):
                        if k in d: print("      %-4s %s"%(k,d[k]))
                    shown+=1
        except Exception: pass
        o+=1
        if shown>12: break
    print()
