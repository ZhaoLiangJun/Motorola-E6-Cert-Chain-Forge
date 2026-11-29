# -*- coding: utf-8 -*-
"""v1.5 界面重构：桌面项页合并（表单 + 预览编辑）、校验页替换为注册登记页。"""
import io

P = r"C:\Users\ZhaoLiangJun\DoubaoWork\chats\2026-11-17\new-chat\E6CertChainForge.py"
t = io.open(P, encoding="utf-8").read()

# ---------------------------------------------------------------- 1) 桌面项页
START = "    # ================================================================ Tab 10 桌面文件\n    def _tab_desktop(self):"
END = "    def _desktop_validate(self):"
i = t.index(START)
j = t.index(END, i)

NEW_DESKTOP = '''    # ================================================================ Tab 5 桌面项
    def _tab_desktop(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=10, pady=8)
        self.nb.add(f, text="⑤ 桌面项")

        outer, card = self._card(f, "一 · 字段（可直接生成；也可载入已有 .desktop 反填）", pad=10)
        outer.pack(fill="x")

        self.var_nd_file = tk.StringVar(value="IDE.desktop")
        self.var_nd_name = tk.StringVar(value="IDE")
        self.var_nd_exec = tk.StringVar(value="IDE")
        self.var_nd_comment = tk.StringVar(value="IDE For E6/A1200")
        self.var_nd_icon = tk.StringVar(value="IDE-sm.png")
        self.var_nd_bigicon = tk.StringVar(value="IDE-big.png")
        self.var_nd_vendor = tk.StringVar(value="移动天使/梦中蝶舞")
        self.var_nd_daemon = tk.StringVar(value="0")
        self.var_nd_type = tk.StringVar(value="Application")
        self.var_nd_dir = tk.StringVar(value="")
        self.var_nd_domain = tk.StringVar(value="")
        self.var_nd_osver = tk.StringVar(value="1.0.0")
        self.var_nd_region = tk.StringVar(value="prc")
        self.var_nd_prog = tk.StringVar(value="")
        self.var_nd_sep = tk.StringVar(value=" = ")

        for c in (1, 3, 5):
            card.columnconfigure(c, weight=1)

        rows = [
            ("文件名", self.var_nd_file, "显示名 Name", self.var_nd_name, "程序 Exec", self.var_nd_exec),
            ("注释 Comment", self.var_nd_comment, "小图标 Icon", self.var_nd_icon, "大图标 BigIcon", self.var_nd_bigicon),
            ("厂商 Vendor", self.var_nd_vendor, "类型 Type", self.var_nd_type, "域 Domain", self.var_nd_domain),
            ("系统版本 OsVersion", self.var_nd_osver, "区域 Region", self.var_nd_region, "Daemon 0/1", self.var_nd_daemon),
            ("目录 Directory", self.var_nd_dir, None, None, None, None),
        ]
        for i, (l1, v1, l2, v2, l3, v3) in enumerate(rows):
            self._lab(card, l1).grid(row=i, column=0, sticky="w", pady=1)
            ttk.Entry(card, textvariable=v1, width=18).grid(row=i, column=1, sticky="we", padx=(6, 14), pady=1)
            if l2:
                self._lab(card, l2).grid(row=i, column=2, sticky="w", pady=1)
                ttk.Entry(card, textvariable=v2, width=14).grid(row=i, column=3, sticky="we", padx=(6, 14), pady=1)
            if l3:
                self._lab(card, l3).grid(row=i, column=4, sticky="w", pady=1)
                ttk.Entry(card, textvariable=v3, width=14).grid(row=i, column=5, sticky="we", padx=6, pady=1)

        i += 1
        row_t = tk.Frame(card, bg=WHITE)
        row_t.grid(row=i, column=0, columnspan=6, sticky="w", pady=(5, 0))
        self._lab(row_t, "模板").pack(side="left")
        self.var_nd_tpl = tk.StringVar(value="IDE（真机 IDE.desktop）")
        self.cb_nd_tpl = ttk.Combobox(row_t, textvariable=self.var_nd_tpl, state="readonly",
                                      values=list(self.ND_TPL.keys()), width=24)
        self.cb_nd_tpl.pack(side="left", padx=(6, 8))
        ttk.Button(row_t, text="套用模板", command=self._nd_apply_tpl).pack(side="left")
        ttk.Button(row_t, text="载入已有…", command=self._desktop_load).pack(side="left", padx=(10, 0))
        ttk.Button(row_t, text="校验字段", command=self._desktop_validate).pack(side="left", padx=(10, 0))
        self._lab(row_t, "分隔符").pack(side="left", padx=(14, 4))
        ttk.Combobox(row_t, textvariable=self.var_nd_sep, width=6, state="readonly",
                     values=[" = ", "="]).pack(side="left")

        i += 1
        row_p = tk.Frame(card, bg=WHITE)
        row_p.grid(row=i, column=0, columnspan=6, sticky="w", pady=(5, 0))
        self._lab(row_p, "签名对象程序").pack(side="left")
        ttk.Entry(row_p, textvariable=self.var_nd_prog, width=52).pack(side="left", padx=6)
        ttk.Button(row_p, text="选文件…", command=self._pick_nd_prog).pack(side="left")
        ttk.Button(row_p, text="用 ④/① 的 leaf", command=self._desktop_use_chain).pack(side="left", padx=(10, 0))

        i += 1
        b2 = tk.Frame(card, bg=WHITE)
        b2.grid(row=i, column=0, columnspan=6, sticky="w", pady=(7, 0))
        ttk.Button(b2, text="生成预览", command=lambda: self._new_desktop(False)).pack(side="left")
        ttk.Button(b2, text="生成并保存", style="Accent.TButton",
                   command=self._new_desktop_save).pack(side="left", padx=8)
        ttk.Button(b2, text="生成 + 注入签名", command=self._new_desktop_sign).pack(side="left")
        ttk.Button(b2, text="保存下面的文本", command=self._desktop_save).pack(side="left", padx=(14, 0))

        wrap = tk.Frame(f, bg=SKY_50)
        wrap.pack(fill="both", expand=True, pady=(6, 0))
        self.txt_desk = self._frame_text(wrap, height=8, font=MONO)
        self.txt_desk.configure(wrap="none")
        self.txt_desk.insert("1.0", fg.DESKTOP_TEMPLATE)
        self._lab(f, "上面生成的内容直接落到这个文本框，可继续手工改；签名只覆盖 Exec 指向的那一个程序文件。",
                  fg=DIM, bg=SKY_50, font=FONT_SM).pack(anchor="w", pady=(4, 0))

'''

t = t[:i] + NEW_DESKTOP + t[j:]

# ---------------------------------------------------------------- 2) 注册登记页替换原校验页
START2 = "    # ================================================================ Tab 5 校验\n    def _tab_verify(self):"
END2 = "    # ================================================================ Tab 6 密钥"
i2 = t.index(START2)
j2 = t.index(END2, i2)

NEW_REG = '''    # ================================================================ Tab 6 注册登记
    def _tab_registry(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=12, pady=10)
        self.nb.add(f, text="⑥ 注册登记")

        outer, card = self._card(f, "让桌面上出现这个应用：SysRegistry 段 + SysMenuTree 项 + SysMime 段")
        outer.pack(fill="x")

        r = 0
        self._lab(card, "应用 ID").grid(row=r, column=0, sticky="w", pady=3)
        self.var_reg_id = tk.StringVar(value="")
        ttk.Entry(card, textvariable=self.var_reg_id, width=40).grid(row=r, column=1, sticky="w", padx=8)
        ttk.Button(card, text="生成新 ID", command=self._reg_new_id).grid(row=r, column=2)
        ttk.Button(card, text="取 ⑤ 的 ID", command=self._reg_from_desktop).grid(row=r, column=3, padx=(8, 0))

        r += 1
        self._lab(card, "显示名").grid(row=r, column=0, sticky="w", pady=3)
        self.var_reg_name = tk.StringVar(value="")
        ttk.Entry(card, textvariable=self.var_reg_name, width=20).grid(row=r, column=1, sticky="w", padx=8)
        self._lab(card, "分类").grid(row=r, column=2, sticky="e")
        self.var_reg_cat = tk.StringVar(value="Extra")
        ttk.Combobox(card, textvariable=self.var_reg_cat, width=12, state="readonly",
                     values=[c for c, _ in fg.REG_CATEGORIES]).grid(row=r, column=3, sticky="w", padx=(6, 0))

        r += 1
        self._lab(card, "Directory").grid(row=r, column=0, sticky="w", pady=3)
        self.var_reg_dir = tk.StringVar(value="")
        ttk.Entry(card, textvariable=self.var_reg_dir, width=20).grid(row=r, column=1, sticky="w", padx=8)
        self._lab(card, "Exec").grid(row=r, column=2, sticky="e")
        self.var_reg_exec = tk.StringVar(value="")
        ttk.Entry(card, textvariable=self.var_reg_exec, width=16).grid(row=r, column=3, sticky="w", padx=(6, 0))

        r += 1
        self._lab(card, "小图标").grid(row=r, column=0, sticky="w", pady=3)
        self.var_reg_icon = tk.StringVar(value="")
        ttk.Entry(card, textvariable=self.var_reg_icon, width=20).grid(row=r, column=1, sticky="w", padx=8)
        self._lab(card, "大图标").grid(row=r, column=2, sticky="e")
        self.var_reg_bigicon = tk.StringVar(value="")
        ttk.Entry(card, textvariable=self.var_reg_bigicon, width=16).grid(row=r, column=3, sticky="w", padx=(6, 0))

        r += 1
        self._lab(card, "MIME（可空）").grid(row=r, column=0, sticky="w", pady=3)
        self.var_reg_mime = tk.StringVar(value="")
        ttk.Entry(card, textvariable=self.var_reg_mime, width=40).grid(row=r, column=1, sticky="we", padx=8)
        self._lab(card, "多个用逗号分隔，第一个为默认打开", fg=DIM, font=FONT_SM).grid(
            row=r, column=2, columnspan=2, sticky="w")

        r += 1
        b = tk.Frame(card, bg=WHITE)
        b.grid(row=r, column=0, columnspan=4, sticky="w", pady=(10, 0))
        ttk.Button(b, text="生成三份片段", style="Accent.TButton",
                   command=self._reg_build).pack(side="left")
        ttk.Button(b, text="保存到输出目录", command=self._reg_save).pack(side="left", padx=8)
        ttk.Button(b, text="只看 SysRegistry", command=lambda: self._reg_show("SysRegistry")).pack(side="left", padx=(14, 0))

        note = ("改完原位追加：/usr/SYSqtapp/am/SysRegistry 末尾加段、SysMenuTree 对应分类的 Items 末尾加 UUID、"
                "SysMime 加 MIME 段；/usr/data_resource/preloadapps/ 里是出厂副本，刷机恢复会覆盖。")
        self._lab(f, note, fg=DIM, bg=SKY_50, font=FONT_SM, wraplength=1150, justify="left").pack(anchor="w", pady=(8, 4))

        wrap = tk.Frame(f, bg=SKY_50)
        wrap.pack(fill="both", expand=True)
        self.txt_reg = self._frame_text(wrap, height=12)
        self._reg_bundle = {}

'''

t = t[:i2] + NEW_REG + t[j2:]
io.open(P, "w", encoding="utf-8").write(t)
print("ok")
