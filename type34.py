import io,re
p=r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG43\usr\SYSqtapp\am\SysRegistry"
t=io.open(p,encoding="utf-8",errors="replace").read()
secs=re.split(r"(?=\[[0-9a-f-]{36}\])",t)
for s in secs:
    m=re.search(r"Type\s*=\s*(\d)",s)
    if m and m.group(1) in "34":
        nm=re.search(r"Name\s*=\s*(.*)",s)
        ex=re.search(r"Exec\s*=\s*(.*)",s)
        print("Type",m.group(1),"|",nm.group(1).strip() if nm else "?","| exec",ex.group(1).strip() if ex else "-")
