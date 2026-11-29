import sys, os, tempfile, json, time
sys.path.insert(0,".")
import E6CertChainForge as G, e6forge as fg
td=tempfile.mkdtemp()
fg.CHAIN_STORE=os.path.join(td,"chains"); os.makedirs(fg.CHAIN_STORE,exist_ok=True)
G.CFG_PATH=os.path.join(td,"state.json")
G.EXT_CFG_PATH=os.path.join(td,"config.json")
a=G.App(); a.update()
print("cfg file created:",os.path.isfile(G.EXT_CFG_PATH))
print("tabs:",[a.nb.tab(i,"text") for i in range(len(a.nb.tabs()))])
c=json.load(open(G.EXT_CFG_PATH,encoding="utf-8"))
c["defaults"]["domain"]=163; c["defaults"]["bits"]=1024
c["device"]["host"]="10.1.2.3"
json.dump(c,open(G.EXT_CFG_PATH,"w",encoding="utf-8"),ensure_ascii=False,indent=2)
a._ext_next=0
a._poll(); a.update()
time.sleep(0.05)
print("domain:",a.var_dom.get(),"bits:",a.var_bits.get(),"host:",a.var_dev_host.get())
print([l for l in a.txt_log.get("1.0","end").splitlines() if "热更新" in l])
a.destroy()