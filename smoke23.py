import sys
sys.path.insert(0,".")
import E6CertChainForge as G
a=G.App(); a.update()
def walk(w):
    for c in w.winfo_children():
        try:
            t=c.cget("text")
        except Exception:
            t=""
        if "同步两条目" in str(t) or "查看生成的证书" in str(t):
            print("FOUND:", t)
        walk(c)
walk(a)
a.destroy()