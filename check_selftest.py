# -*- coding: utf-8 -*-
import os, subprocess, sys
d = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat"
exe = os.path.join(d, "dist", "E6CertChainForge.exe")
print("size", os.path.getsize(exe))
rep = os.path.join(d, "dist", "selftest_report.txt")
if os.path.exists(rep):
    print("report mtime", os.path.getmtime(rep))
    print(open(rep, encoding="utf-8").read())
r = subprocess.run([exe, "--selftest"], capture_output=True, timeout=120)
print("rc", r.returncode)
print("stdout:", r.stdout.decode("utf-8", "replace"))
print("stderr:", r.stderr.decode("utf-8", "replace")[:2000])
print("--- report after ---")
print(open(rep, encoding="utf-8").read())
