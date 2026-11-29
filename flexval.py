# -*- coding: utf-8 -*-
sec={0:0,1:0,2:0,3:0,4:0,5:536870912,6:0,7:512,8:0}
gen={0:3355695040,1:443611376,2:2178351495,3:10198269,4:4289629088,5:797050623,6:3890003967,7:3686827527,8:2143440896,9:3182592,10:1078069248,11:0}
def val(tbl,id):
    w=id>>5; b=id&31
    if w not in tbl: return None,w,b
    return (1 if (tbl[w]>>b)&1 else 0),w,b
ids=[0x3f,0x41,0x68,0xa2,0xce,0xcf,0xf6,0xf7,0x112]
print("ezx_security.cfg (/usr/securesetup) 中安全相关 flex 位：")
for i in ids:
    v,w,b=val(sec,i)
    print("  flex 0x%03X (%3d) -> word %d bit %2d = %s"%(i,i,w,b,"缺失" if v is None else v))
print("\n若回退到 ezx_flexbit.cfg (/usr/setup)：")
for i in ids+[0xbd,0xe9]:
    v,w,b=val(gen,i)
    print("  flex 0x%03X (%3d) -> word %d bit %2d = %s"%(i,i,w,b,"缺失" if v is None else v))
print("\n两文件已置位的全部 flex 位：")
for nm,t in (("security",sec),("flexbit",gen)):
    on=[]
    for w,vv in sorted(t.items()):
        for b in range(32):
            if (vv>>b)&1: on.append(w*32+b)
    print("  %s: %s"%(nm,", ".join("0x%X(%d)"%(x,x) for x in on)))
