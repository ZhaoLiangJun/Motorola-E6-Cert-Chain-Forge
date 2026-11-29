import sys, traceback, os
sys.path.insert(0,".")
try:
    import E6CertChainForge as G
    a=G.App()
    a.update()
    print("tabs", len(a.nb.tabs()))
    a.destroy()
except Exception:
    traceback.print_exc()