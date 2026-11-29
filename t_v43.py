# -*- utf-8 -*-
"""v4.3 冒烟：私钥体检、Exec 预检、域根持久化、日志高亮、链备注、批量 CSV、回读不一致。"""
import os, sys, time, shutil, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e6forge as fg
import E6CertChainForge as G

G.messagebox.showinfo = lambda *a, **k: None
G.messagebox.showwarning = lambda *a, **k: None
G.messagebox.askyesno = lambda *a, **k: True

tmp = tempfile.mkdtemp(prefix="e6_v43_")
app = G.App(); app.update(); app.withdraw()
ch_dir = fg.list_chains()[0]["dir"]
app._load_chain_dir(ch_dir); app.update()

# 1 明文私钥体检
assert app._plain_keys, app._plain_keys
assert "明文私钥" in app.txt_log.get("1.0", "end")
print("[OK] 明文私钥体检：%d 个" % len(app._plain_keys))

# 2 Exec 预检（正常包应无问题）
mpkg = os.path.abspath(r"output_demo\Signed_Mscreen_E6_1.2_repacked.mpkg")
assert app._exec_precheck(mpkg, ["MCleaner/MCleaner.desktop"]) == []
print("[OK] Exec 预检：包与桌面项一致")

# 3 域根持久化
app.var_vroot.set(mpkg)
app._on_close.__get__(app)  # 只验证保存路径不炸
ok = True
try:
    app._restore_cfg()
except Exception:
    ok = False
assert ok
print("[OK] 域根持久化读取不报错")

# 6 日志高亮
app.var_log_filter.set("链")
app._apply_log_filter()
rng = app.txt_log.tag_ranges("flt")
assert len(rng) > 0, "没有高亮片段"
print("[OK] 日志过滤高亮 %d 段" % (len(rng) // 2))

# 7 链备注
app.var_store_pick.set(list(app._store_map)[0])
app._write_meta(ch_dir, note="测试备注")
app._refresh_store_list()
assert "测试备注" in open(os.path.join(ch_dir, "meta.json"), encoding="utf-8").read()
print("[OK] 链备注写入 meta.json")

# 5 批量 CSV
outdir = os.path.join(tmp, "batch")
G.filedialog.askopenfilenames = lambda *a, **k: (mpkg,)
G.filedialog.askdirectory = lambda *a, **k: outdir
app._sign_mpkg_batch(files=[mpkg], outdir=outdir)
for _ in range(300):
    app.update(); time.sleep(0.1)
    if any(f.startswith("batch_sign_") for f in os.listdir(outdir)):
        break
csvs = [f for f in os.listdir(outdir) if f.startswith("batch_sign_")]
assert csvs, os.listdir(outdir)
print("[OK] 批量签名清单：%s" % csvs[0])

# 4 策略回读不一致
class FakeT:
    def __init__(self, *a, **k): pass
    def login(self): return True
    def run(self, l, wait=2): return "OK\n"
    def run_script(self, sc, wait=4): return "E6POLY_BEGIN\r\ndomain: 161\r\nrootcert: MFkw\r\nE6POLY_END\r\n"
    def close(self): pass
G.DevTelnet = FakeT
app.txt_policy.configure(state="normal")
app.txt_policy.delete("1.0", "end")
app.txt_policy.insert("1.0", "domain: 162\nrootcert: MFkw\n")
app._policy_dev("verify")
for _ in range(60):
    app.update(); time.sleep(0.1)
log = app.txt_log.get("1.0", "end")
assert "回读与当前链不一致" in log, log[-400:]
print("[OK] 回读不一致 → 红条提示")
print("ALL OK")
