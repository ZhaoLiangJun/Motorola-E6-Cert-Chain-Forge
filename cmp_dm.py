import re,sys,os
sys.path.insert(0, os.getcwd())
import importlib.util
spec=importlib.util.spec_from_file_location("an","dm_setup_analyze.py"); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
base=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R"
def uris(p):
    s=open(p,encoding="utf-8",errors="replace").read()
    return [x.group(1) for x in re.finditer(r"^\[(.+)\]$", s, re.M)]
a=uris(base+r"\CG43\usr\setup\root.mdf"); b=uris(base+r"\CG42\root.mdf")
print("CG43 rootfs 内 usr/setup: %d URI"%len(a)); print("CG42 (=roflash3 /usr/setup 运行时): %d URI"%len(b))
sa=set(a); sb=set(b)
print("\n只在 CG43 版本里(%d):"%len(sa-sb)); [print("  ",u) for u in list(sa-sb)[:15]]
print("\n只在 CG42 版本里(%d):"%len(sb-sa)); [print("  ",u) for u in list(sb-sa)[:15]]
for f in ("CG42\\root.wbxml","CG42\\devdetail.wbxml"):
    ns=m.decode_wbxml(os.path.join(base,f))
    print("\n=== %s : %d 节点 ==="%(f,len(ns)))
    for n in ns[:10]:
        print("   %-24s type=%s acl=%s data=%r"%(n["name"],m.TYPE_NAME.get(n["type"],n["type"]),m.acl_str(n["acl"]),n["data"]))
