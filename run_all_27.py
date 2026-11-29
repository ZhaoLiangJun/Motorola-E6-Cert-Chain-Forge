# -*- coding: utf-8 -*-
"""全量回归：逐套跑既有测试 + 本轮 v2.6 两套。"""
import subprocess, os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
tests = ["test_v22.py", "test_v21.py", "test_v20.py", "test_v19.py", "test_gui_smoke.py",
         "test_v14.py", "test_v15.py", "t_v24_core.py", "t_v24_gui.py", "t_v25_core.py",
         "t_v25_gui.py", "t_center.py", "t_v26_core.py", "t_v26_gui.py",
         "t_v28_core.py", "t_v28_gui.py", "t_v29_gui.py", "t_v30_gui.py", "t_v30_verify.py"]
bad = []
for t in tests:
    p = os.path.join(HERE, t)
    if not os.path.isfile(p):
        print("%-18s SKIP（不存在）" % t)
        continue
    r = subprocess.run([PY, p], cwd=HERE, capture_output=True, text=True, encoding="utf-8", timeout=600)
    out = (r.stdout or "") + (r.stderr or "")
    fail = r.returncode != 0 or "FAIL" in out
    print("%-18s %s  rc=%d" % (t, "FAIL" if fail else "PASS", r.returncode))
    if fail:
        bad.append(t)
        print("\n".join([l for l in out.splitlines() if "FAIL" in l or "Error" in l][-6:]))
print("\n失败套件：%s" % (bad or "无"))
sys.exit(1 if bad else 0)
