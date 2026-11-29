# -*- coding: utf-8 -*-
import os, glob
d = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat"
for p in sorted(glob.glob(os.path.join(d, "reg_*.log"))) + [os.path.join(d, "v14.log")]:
    print("##", os.path.basename(p), os.path.getsize(p))
    txt = open(p, encoding="utf-8", errors="replace").read().strip().splitlines()
    for line in txt[-4:]:
        print("   ", line)
