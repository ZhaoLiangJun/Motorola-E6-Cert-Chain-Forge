    def _tab_cipher(self):
        f = tk.Frame(self.nb, bg=SKY_50, padx=12, pady=10)
        self.nb.add(f, text="⑫ 密文解析")

        outer, card = self._card(f, "输入：一段 EzXApp-Exec-RSA-SHA1 密文 + 一张证书", pad=10)
        outer.pack(fill="x")
        self.cipher_t_cipher = None

        r = 0
        self._lab(card, "密文（Base64）").grid(row=r, column=0, sticky="nw", pady=(2, 4))
        t_cipher = tk.Text(card, height=3, font=MONO, bg=SKY_50, fg=INK, wrap="char",
                           highlightthickness=1, highlightbackground=LINE, bd=0)
        t_cipher.grid(row=r, column=1, columnspan=3, sticky="we", padx=8, pady=(2, 4))
        card.columnconfigure(1, weight=1)

        r += 1
        cb1 = tk.Frame(card, bg=WHITE)
        cb1.grid(row=r, column=1, columnspan=3, sticky="w", padx=8)
        ttk.Button(cb1, text="从 .desktop 取…",
                   command=lambda: self._cipher_fill(t_cipher, None, None, "desktop")).pack(side="left")
        ttk.Button(cb1, text="从 mpkg 取…",
                   command=lambda: self._cipher_fill(t_cipher, None, None, "mpkg")).pack(side="left", padx=6)
        ttk.Button(cb1, text="清空", command=lambda: t_cipher.delete("1.0", "end")).pack(side="left")

        r += 1
        self._lab(card, "证书").grid(row=r, column=0, sticky="nw", pady=(8, 4))
        t_cert = tk.Text(card, height=3, font=MONO, bg=SKY_50, fg=INK, wrap="char",
                         highlightthickness=1, highlightbackground=LINE, bd=0)
        t_cert.grid(row=r, column=1, columnspan=3, sticky="we", padx=8, pady=(8, 4))

        r += 1
        cb2 = tk.Frame(card, bg=WHITE)
        cb2.grid(row=r, column=1, columnspan=3, sticky="w", padx=8)
        ttk.Button(cb2, text="从文件读…", command=lambda: self._cipher_pick_cert(t_cert)).pack(side="left")
        ttk.Button(cb2, text="用当前链的签名证书",
                   command=lambda: self._cipher_use_chain(t_cert)).pack(side="left", padx=6)
        ttk.Button(cb2, text="用官方签名证书",
                   command=lambda: self._cipher_use_official(t_cert)).pack(side="left")
        ttk.Button(cb2, text="清空", command=lambda: t_cert.delete("1.0", "end")).pack(side="left", padx=6)

        r += 1
        self._lab(card, "原程序（可选）").grid(row=r, column=0, sticky="w", pady=(8, 0))
        self.var_cipher_exe = tk.StringVar()
        ttk.Entry(card, textvariable=self.var_cipher_exe, width=70).grid(
            row=r, column=1, columnspan=2, sticky="we", padx=8, pady=(8, 0))
        cb3 = tk.Frame(card, bg=WHITE)
        cb3.grid(row=r, column=3, sticky="w", pady=(8, 0))
        ttk.Button(cb3, text="选择文件…", command=self._cipher_pick_exe).pack(side="left")
        ttk.Button(cb3, text="从 mpkg 里的 Exec 取",
                   command=self._cipher_exe_from_mpkg).pack(side="left", padx=6)

        r += 1
        bar = tk.Frame(card, bg=WHITE)
        bar.grid(row=r, column=0, columnspan=4, sticky="w", pady=(10, 0))
        ttk.Button(bar, text="解析密文", style="Accent.TButton",
                   command=self._cipher_parse).pack(side="left")
        ttk.Button(bar, text="复制结果", command=self._cipher_copy).pack(side="left", padx=8)
        ttk.Button(bar, text="另存为…", command=self._cipher_save).pack(side="left")
        self._lab(bar, "判据：块头 00 01 · DigestInfo@221（2048 位）· 块尾 20 B = Exec 的 SHA1。",
                  fg=DIM, bg=WHITE, font=FONT_SM).pack(side="left", padx=10)

        out = tk.Frame(f, bg=SKY_50)
        out.pack(fill="both", expand=True, pady=(10, 0))
        self.txt_cipher = tk.Text(out, wrap="none", font=MONO, bg="#0b3b57", fg="#e0f2fe",
                                  bd=0, padx=10, pady=8)
        ys = ttk.Scrollbar(out, orient="vertical", command=self.txt_cipher.yview)
        xs = ttk.Scrollbar(out, orient="horizontal", command=self.txt_cipher.xview)
        self.txt_cipher.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        self.txt_cipher.pack(fill="both", expand=True)
        self.txt_cipher.insert("1.0", "粘贴密文与证书后点「解析密文」。\n"
                                      "有原程序就看得到 SHA1 比对；没有就只解结构。")

        self.cipher_t_cipher = t_cipher
        self.cipher_t_cert = t_cert
        self._cipher_last = ""

    def _cipher_parse(self):
        """解析当前页上的密文：给原程序就做完整验签，不给只解结构。"""
        t_cipher, t_cert = self.cipher_t_cipher, self.cipher_t_cert
        sig_b64 = "".join(t_cipher.get("1.0", "end").split())
        cert_txt = t_cert.get("1.0", "end").strip()
        if not sig_b64:
            messagebox.showinfo("解析", "先填密文。")
            return
        try:
            sig = base64.b64decode(sig_b64)
        except Exception as e:
            messagebox.showwarning("解析", "密文不是合法 Base64：%s" % e)
            return
        cert_der = None
        if cert_txt:
            body = "".join([ln for ln in cert_txt.splitlines()
                            if not ln.startswith("-----")]).strip()
            try:
                cert_der = base64.b64decode(body)
            except Exception:
                try:
                    cert_der = fg.load_cert_any(cert_txt)
                except Exception:
                    cert_der = None
        if cert_der is None:
            messagebox.showinfo("解析", "证书这栏没给可用的 DER / Base64。")
            return
        exe_p = self.var_cipher_exe.get().strip()
        data = None
        if exe_p and os.path.isfile(exe_p):
            data = open(exe_p, "rb").read()

        try:
            if data is not None:
                rep = fg.signature_report(cert_der, sig, data, label=os.path.basename(exe_p))
                text = self._entry_text({"kind": "sig", "name": "手工解析", "sig": sig, "rep": rep})
            else:
                info = fg.cert_brief(cert_der)
                block = fg.rsa_public_block(info["pub"], sig)
                bits = info["pub"].key_size
                b64 = base64.b64encode(sig).decode()
                L = ["【密文解析（未给原程序，只解结构）】",
                     "Base64 长度 : %d 字符" % len(b64),
                     "解码后      : %d 字节" % len(sig),
                     "RSA 位数    : %d（模数 %d B）" % (bits, (bits + 7) // 8),
                     "",
                     "—— 密文（Base64）——", b64,
                     "",
                     "—— 公钥解密后的填充块 ——"]
                for i in range(0, len(block), 32):
                    L.append("  %04X  %s" % (i, " ".join("%02X" % b for b in block[i:i + 32])))
                di = block.find(fg.DIGESTINFO_SHA1)
                ok = block[:2] == b"\x00\x01" and b"\x00" in block[2:]
                L += ["",
                      "块类型 00 01 : %s" % ("签名（PKCS#1 v1.5 type 1）" if ok else "不是标准签名块"),
                      "DigestInfo   : %s" % (("偏移 %d" % di) if di >= 0 else "未找到"),
                      "签名内 SHA1  : %s" % block[-20:].hex().upper(),
                      "",
                      "填上 Exec 原程序后再解析一次，就能把这段 SHA1 与文件实算值比对。"]
                text = "\n".join(L)
        except Exception as e:
            messagebox.showwarning("解析", "解不开：%s" % e)
            return
        self._cipher_last = text
        self.txt_cipher.configure(state="normal")
        self.txt_cipher.delete("1.0", "end")
        self.txt_cipher.insert("1.0", text)
        self.log("密文解析：%d B 密文，%s" % (len(sig), "已比对原程序" if data is not None else "仅解结构"))

    def _cipher_copy(self):
        txt = self._cipher_last or self.txt_cipher.get("1.0", "end")
        self.clipboard_clear()
        self.clipboard_append(txt)
        messagebox.showinfo("复制", "解析结果已复制到剪贴板。")

    def _cipher_save(self):
        txt = self._cipher_last or self.txt_cipher.get("1.0", "end")
        p = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="密文解析.txt",
                                         initialdir=self.var_out.get().strip() or None,
                                         filetypes=[("文本", "*.txt"), ("全部", "*.*")])
        if not p:
            return
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(txt)
        messagebox.showinfo("保存", "已写入：\n%s" % p)

    def _cipher_dialog(self):
        """兼容旧入口：切到 ⑫ 页。"""
        self.nb.select(11)
        self.log("已切到 ⑫ 密文解析页")

    def _cipher_exe_from_mpkg(self):
        """从 mpkg 里挑一个可执行文件当「原程序」。"""
        p = filedialog.askopenfilename(title="选择 mpkg",
                                       filetypes=[("mpkg", "*.mpkg *.tar.gz"), ("全部", "*.*")])
        if not p:
            return
        try:
            datas = fg._mpkg_members(p)
            desk = fg.find_desktop(datas)
            exe = fg.find_exec(datas, desk, fg.desktop_exec_name(datas[desk].decode("utf-8", "replace")) or "") \
                if desk else None
            if not exe:
                messagebox.showinfo("读取", "这个包里找不到 Exec 指向的文件。")
                return
            tmp = os.path.join(tempfile.gettempdir(), "e6_exe_" + os.path.basename(exe))
            with open(tmp, "wb") as fh:
                fh.write(datas[exe])
            self.var_cipher_exe.set(tmp)
            self.log("密文解析：已从包内取出 %s（%d B）" % (exe, len(datas[exe])))
        except Exception as e:
            messagebox.showwarning("读取", str(e))

