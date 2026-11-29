b=open(r"C:\Users\ZhaoLiangJun\Documents\E6E_CMCC_Nolock_R535C12_G_11.85.06R\CG37\cert\x509\CFCAROOT.cer","rb").read()
print(len(b), b[:16].hex())
def der(x,o):
    t=x[o]; o+=1
    l=x[o]; o+=1
    if l&0x80:
        k=l&0x7f; l=int.from_bytes(x[o:o+k],"big"); o+=k
    return t,x[o:o+l],o+l
t,c,o=der(b,0); print("outer",hex(t),len(c),o)
t,s,o2=der(c,0); print("cert seq",hex(t),len(s),o2)
t,tbs,o3=der(s,0); print("tbs",hex(t),len(tbs))
t,a,o4=der(tbs,0); print("ver",hex(t),len(a))
t,ser,o5=der(tbs,o4); print("serial",ser.hex())
t,sig,o6=der(tbs,o5); print("sigalg",len(sig))
t,iss,o7=der(tbs,o6); print("issuer len",len(iss))
t,val,o8=der(tbs,o7); print("valid len",len(val), val.hex())
t,sub,o9=der(tbs,o8); print("subject len",len(sub))
t,spki,o10=der(tbs,o9); print("spki len",len(spki))
