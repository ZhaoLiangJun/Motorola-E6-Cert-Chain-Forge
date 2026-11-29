import sys; sys.path.insert(0,".")
import E6CertChainForge as G
print("作者:", G.APP_AUTHOR, G.APP_PHONE)
print(G.ABOUT_TEXT.splitlines()[0:6])
print([l for l in G.HELP_TEXT.splitlines() if "作者" in l or "联系" in l][:4])