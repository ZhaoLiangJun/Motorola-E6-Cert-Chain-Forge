# -*- coding: utf-8 -*-
import os
import E6CertChainForge as g

os.environ["E6_TAB"] = "4"
app = g.App()
app.update()
print("len:", len(app.nb.tabs()))
for i, t in enumerate(app.nb.tabs()):
    print(i, repr(app.nb.tab(t, "text")))
app.nb.select(4)
app.update()
print("selected idx:", app.nb.index(app.nb.select()), repr(app.nb.tab(app.nb.select(), "text")))
print("E6_TAB env:", os.environ.get("E6_TAB"))
print("txt_desk exists:", hasattr(app, "txt_desk"), "txt_reg:", hasattr(app, "txt_reg"))
app.destroy()
