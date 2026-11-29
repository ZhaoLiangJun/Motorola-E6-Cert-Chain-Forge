# -*- coding: utf-8 -*-
"""调试：打印 _poll 消费到的 text 项与异常。"""
import os, sys, time, traceback
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import E6CertChainForge as G

orig = G.App._poll
app_ref = {}

def patched(self):
    try:
        while True:
            kind, payload = self.q.get_nowait()
            print("Q>", kind, (len(payload[1]) if kind == "text" else str(payload)[:60]))
            if kind == "text":
                box, txt = payload
                print("   box is txt_policy?", box is getattr(self, "txt_policy", None),
                      "state=", box.cget("state"))
                box.configure(state="normal")
                box.delete("1.0", "end")
                box.insert("1.0", txt)
                print("   after insert len=", len(box.get("1.0", "end")))
            else:
                self.q.put((kind, payload))
                break
    except Exception:
        traceback.print_exc()
    self.after(120, orig)

G.App._poll = patched
G.messagebox.showinfo = lambda *a, **k: None

app = G.App()
for _ in range(20): app.update(); time.sleep(0.03)
app.withdraw()
app._policy_dev("pull"); pump = 8
end = time.time() + pump
while time.time() < end:
    app.update(); time.sleep(0.03)
print("FINAL len:", len(app.txt_policy.get("1.0", "end").strip()))
app.destroy()
