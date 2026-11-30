"""
MEGA VAULT PRO  v2.6.0  (2026 • Secure Build)
Main application window — CustomTkinter GUI
Tabs: Downloader | Proxies (.txt) | Vault | Cloud (Gmail) | Settings
Security: no secrets in code, encrypted config, TLS verify always ON.
"""
from __future__ import annotations
import os, sys, threading, queue, webbrowser, tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path

import customtkinter as ctk

from security import SecureConfig, setup_logging, validate_mega_url
from proxy_manager import ProxyPool, ProxyRecord
from mega_engine import MegaEngine, MegaLink, DownloadJob, human_size
from preview_server import PreviewServer
from vault_manager import VaultManager
from auth_manager import CloudAuth
from cloud_sync import CloudSync

APP_NAME = "MEGA Vault Pro"
APP_VERSION = "2.7.0"
THEME = {"bg": "#06080c", "panel": "#0d1218", "accent": "#ff2b2b", "mint": "#34d399"}

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
log = setup_logging(BASE_DIR / "logs")


class App(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_NAME}  v{APP_VERSION}")
        self.geometry("1120x720")
        self.minsize(980, 640)
        self.configure(fg_color=THEME["bg"])

        # ---- secure core ----
        self.cfg = SecureConfig(BASE_DIR / "config.enc")
        self.pool = ProxyPool(self.cfg, auto_save=True)
        self.engine = MegaEngine(self.cfg, self.pool)
        self.preview = PreviewServer(self.engine)
        self._probe_after = None
        self._last_probe = ""
        self._preview_info: dict | None = None
        self.vault = VaultManager(self.cfg, BASE_DIR / "vault")
        # ---- cloud (Gmail account + cross-device sync) ----
        self.cloud_auth = CloudAuth(self.cfg, self.engine.session, log)
        self.cloud = CloudSync(self.cfg, self.cloud_auth, self.engine.session,
                               self.vault, self.pool, log)
        self.cloud.on_status = self._say
        if self.cloud_auth.account:            # saved session mila → auto-login + restore
            self.after(1200, self._cloud_restore)
        self.events: queue.Queue = queue.Queue()
        self.jobs: list[DownloadJob] = []

        self._build_shell()
        self._build_tab_download()
        self._build_tab_proxy()
        self._build_tab_vault()
        self._build_tab_cloud()
        self._build_tab_settings()
        self._poll_events()
        # restore auto-rotate timer from last session
        self.pool.resume_schedule(on_rotate=self._on_auto_rotated)

    # ================= SHELL =================
    def _build_shell(self) -> None:
        top = ctk.CTkFrame(self, fg_color=THEME["panel"], corner_radius=0, height=64)
        top.pack(fill="x", side="top")
        ctk.CTkLabel(top, text="◈  MEGA VAULT PRO",
                     font=("Segoe UI", 20, "bold"), text_color="#ffffff").pack(side="left", padx=18, pady=12)
        self.proxy_pill = ctk.CTkLabel(top, text="● DIRECT (no proxy)",
                     font=("Segoe UI", 12, "bold"), text_color=THEME["mint"])
        self.proxy_pill.pack(side="right", padx=18)
        self.tabs = ctk.CTkTabview(self, fg_color=THEME["bg"],
                                   segmented_button_fg_color=THEME["panel"],
                                   segmented_button_selected_color=THEME["accent"])
        self.tabs.pack(fill="both", expand=True, padx=12, pady=10)
        for t in ("⬇ Downloader", "🌐 Proxies", "🔐 Vault", "☁ Cloud", "⚙ Settings"):
            self.tabs.add(t)

    # ================= TAB 1: DOWNLOADER =================
    def _build_tab_download(self) -> None:
        f = self.tabs.tab("⬇ Downloader")
        ctk.CTkLabel(f, text="MEGA links paste karein (aik line me aik link):",
                     font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=10, pady=(8, 4))
        self.link_box = ctk.CTkTextbox(f, height=110, font=("Consolas", 11),
                                       fg_color="#0a0e14", border_color="#1e293b")
        self.link_box.pack(fill="x", padx=10)
        self.link_box.insert("1.0", "https://mega.nz/file/XXXX#key...")
        self._placeholder = True
        # link paste/type hote hi foran file ki info + preview (button dabane ki zarurat nahi)
        self.link_box.bind("<FocusIn>", self._clear_placeholder)
        self.link_box.bind("<<Paste>>", lambda e: self._schedule_probe(60))
        self.link_box.bind("<KeyRelease>", lambda e: self._schedule_probe(350))

        pv = ctk.CTkFrame(f, fg_color="#121922"); pv.pack(fill="x", padx=10, pady=(8, 0))
        self.preview_lbl = ctk.CTkLabel(pv, text="👁 Link paste karte hi yahan file ka naam/size aur preview aa jayega.",
                                        font=("Segoe UI", 12), anchor="w", text_color="#94a3b8")
        self.preview_lbl.pack(side="left", fill="x", expand=True, padx=12, pady=8)
        self.auto_preview = ctk.CTkCheckBox(pv, text="Auto-preview", font=("Segoe UI", 12, "bold"))
        self.auto_preview.pack(side="right", padx=(6, 12)); self.auto_preview.select()
        self.preview_btn = ctk.CTkButton(pv, text="👁 Preview", width=110, state="disabled",
                                         fg_color="#0ea5e9", command=self._open_preview)
        self.preview_btn.pack(side="right", padx=6)

        row = ctk.CTkFrame(f, fg_color="transparent"); row.pack(fill="x", padx=10, pady=8)
        ctk.CTkButton(row, text="＋ Queue me Add", fg_color=THEME["accent"],
                      hover_color="#c11212", command=self._queue_links).pack(side="left", padx=(0, 8))
        ctk.CTkButton(row, text="▶ Start All", fg_color="#059669",
                      command=self._start_all).pack(side="left", padx=8)
        ctk.CTkButton(row, text="⏸ Pause All", fg_color="#475569",
                      command=self._pause_all).pack(side="left", padx=8)
        self.to_vault = ctk.CTkCheckBox(row, text="Vault me save karo (C: par jagah nahi lega)",
                                        font=("Segoe UI", 12, "bold")); 
        self.to_vault.pack(side="right"); self.to_vault.select()

        self.job_list = ctk.CTkScrollableFrame(f, fg_color=THEME["panel"], height=260)
        self.job_list.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.status = ctk.CTkLabel(f, text="Ready.", font=("Segoe UI", 11), text_color="#94a3b8")
        self.status.pack(anchor="w", padx=12, pady=(0, 8))

    # ---------- instant preview ----------
    def _clear_placeholder(self, _e=None) -> None:
        if self._placeholder:
            self.link_box.delete("1.0", "end"); self._placeholder = False

    def _schedule_probe(self, delay_ms: int) -> None:
        if self._probe_after:
            try: self.after_cancel(self._probe_after)
            except Exception: pass
        self._placeholder = False
        self._probe_after = self.after(delay_ms, self._probe_links)

    def _probe_links(self) -> None:
        links = [l.strip() for l in self.link_box.get("1.0", "end").splitlines()
                 if validate_mega_url(l.strip())]
        if not links:
            return
        first = links[0]
        if first == self._last_probe:
            return
        self._last_probe = first
        self.preview_btn.configure(state="disabled")
        self.preview_lbl.configure(text="⏳ MEGA se file info la rahe hain…", text_color="#94a3b8")
        solo = len(links) == 1

        def run() -> None:
            try:
                info = self.engine.file_info(MegaLink.parse(first))
                self.events.put(("preview_ready", (info, solo)))
            except Exception as e:
                self.events.put(("preview_fail", str(e)[:140]))
        threading.Thread(target=run, daemon=True).start()

    def _open_preview(self) -> None:
        info = self._preview_info
        if not info:
            return
        try:
            webbrowser.open(self.preview.url_for(info))
            self._say(f"👁 Preview khul gaya: {info['name']}")
        except Exception as e:
            messagebox.showerror("Preview", str(e))

    def _queue_links(self) -> None:
        raw = self.link_box.get("1.0", "end").splitlines()
        added = 0
        for line in raw:
            line = line.strip()
            if not line:
                continue
            if not validate_mega_url(line):
                self._say(f"❌ Invalid link skip: {line[:60]}")
                continue
            link = MegaLink.parse(line)
            job = DownloadJob(link=link, save_to_vault=bool(self.to_vault.get()))
            self.jobs.append(job)
            self._render_job(job); added += 1
        self._say(f"✔ {added} link(s) queue me add ho gaye.")

    def _render_job(self, job: DownloadJob) -> None:
        card = ctk.CTkFrame(self.job_list, fg_color="#121922")
        card.pack(fill="x", pady=4, padx=4)
        lbl = ctk.CTkLabel(card, text=f"📦 {job.link.file_id[:12]}…  •  {job.state}",
                           font=("Segoe UI", 12, "bold"), anchor="w")
        lbl.pack(fill="x", padx=10, pady=(6, 0))
        bar = ctk.CTkProgressBar(card, height=10, progress_color=THEME["mint"])
        bar.pack(fill="x", padx=10, pady=6); bar.set(0)
        job._ui = (card, bar, lbl)

    def _start_all(self) -> None:
        for job in self.jobs:
            if job.state in ("queued", "paused", "failed"):
                threading.Thread(target=self.engine.download,
                                 args=(job, self.vault, self.events), daemon=True).start()
        self._say("▶ Downloads start — active proxy se traffic ja raha hai.")

    def _pause_all(self) -> None:
        for j in self.jobs:
            j.pause_flag.set()
        self._say("⏸ Sab downloads pause.")

    # ================= TAB 2: PROXIES =================
    def _build_tab_proxy(self) -> None:
        f = self.tabs.tab("🌐 Proxies")
        ctk.CTkLabel(f, text="Proxy List  (.txt file upload karein  →  ip:port  ya  ip:port:user:pass)",
                     font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=10, pady=(8, 4))
        row = ctk.CTkFrame(f, fg_color="transparent"); row.pack(fill="x", padx=10, pady=4)
        ctk.CTkButton(row, text="📄 .txt Upload", fg_color=THEME["accent"],
                      command=self._import_txt).pack(side="left", padx=(0, 8))
        ctk.CTkButton(row, text="⚡ Sab Test Karo", fg_color="#0ea5e9",
                      command=self._test_all).pack(side="left", padx=8)
        ctk.CTkButton(row, text="🔀 Abhi Server Badlo", fg_color="#059669",
                      command=self._manual_rotate).pack(side="left", padx=8)
        ctk.CTkButton(row, text="🗑 Clear Dead", fg_color="#475569",
                      command=self._clear_dead).pack(side="left", padx=8)

        self.proxy_list = ctk.CTkScrollableFrame(f, fg_color=THEME["panel"], height=240)
        self.proxy_list.pack(fill="both", expand=True, padx=10, pady=6)
        self._refresh_proxy_ui()

        # ---- auto rotate panel ----
        panel = ctk.CTkFrame(f, fg_color="#121922"); panel.pack(fill="x", padx=10, pady=(0, 10))
        self.auto_var = tk.BooleanVar(value=self.pool.auto_enabled)
        ctk.CTkSwitch(panel, text="Auto server change (khud-ba-khud)",
                      variable=self.auto_var, font=("Segoe UI", 12, "bold"),
                      command=self._toggle_auto).pack(side="left", padx=12, pady=10)
        ctk.CTkLabel(panel, text="Har kitni dair baad badle?",
                     font=("Segoe UI", 12)).pack(side="left", padx=(16, 6))
        self.min_label = ctk.CTkLabel(panel, text=f"{self.pool.interval_minutes} min",
                                      font=("Segoe UI", 12, "bold"), text_color=THEME["mint"])
        self.min_label.pack(side="right", padx=12)
        self.slider = ctk.CTkSlider(panel, from_=30, to=1440, number_of_steps=47,
                                    width=260, command=self._slide)
        self.slider.pack(side="right", padx=6); self.slider.set(self.pool.interval_minutes)
        self.count_label = ctk.CTkLabel(panel, text="", font=("Consolas", 11), text_color="#94a3b8")
        self.count_label.pack(side="right", padx=10)

    def _import_txt(self) -> None:
        path = filedialog.askopenfilename(filetypes=[("Text files", "*.txt")])
        if not path:
            return
        try:
            n = self.pool.load_txt_file(Path(path))
            self._refresh_proxy_ui()
            self._say(f"✔ {n} proxies .txt se import ho gaye (encrypted save).")
        except Exception as e:
            messagebox.showerror("Import failed", str(e))

    def _test_all(self) -> None:
        def run():
            self.pool.test_all(timeout=8, workers=20)
            self.events.put(("proxies", None))
            self.events.put(("say", "⚡ Testing complete — green = working."))
        threading.Thread(target=run, daemon=True).start()
        self._say("⚡ Testing proxies…")

    def _manual_rotate(self) -> None:
        rec = self.pool.rotate(manual=True)
        self._refresh_proxy_ui(); self._update_pill()
        self._say(f"🔀 Server change → {rec.label() if rec else 'DIRECT'}")

    def _clear_dead(self) -> None:
        self.pool.clear_dead(); self._refresh_proxy_ui()
        self._say("🗑 Dead proxies hata diye.")

    def _toggle_auto(self) -> None:
        self.pool.set_auto(self.auto_var.get(), on_rotate=self._on_auto_rotated)
        self._say("⏱ Auto-rotate " + ("ON" if self.auto_var.get() else "OFF"))

    def _slide(self, v: float) -> None:
        mins = int(v)
        self.min_label.configure(text=f"{mins} min" if mins < 60 else f"{mins//60}h {mins%60:02d}m")
        self.pool.set_interval(mins, on_rotate=self._on_auto_rotated)

    def _on_auto_rotated(self, rec: ProxyRecord | None) -> None:
        self.events.put(("say", f"⏱ Auto server change → {rec.label() if rec else 'DIRECT'}"))
        self.events.put(("proxies", None))

    def _refresh_proxy_ui(self) -> None:
        for w in self.proxy_list.winfo_children():
            w.destroy()
        if not self.pool.records:
            ctk.CTkLabel(self.proxy_list, text="Koi proxy nahi — .txt upload karein.",
                         text_color="#64748b").pack(pady=20)
            return
        for rec in self.pool.records:
            dot = {"alive": "🟢", "dead": "🔴"}.get(rec.status, "⚪")
            active = "  ◀ ACTIVE" if self.pool.active == rec else ""
            row = ctk.CTkFrame(self.proxy_list, fg_color="#0a0e14")
            row.pack(fill="x", pady=2, padx=4)
            ctk.CTkLabel(row, text=f"{dot} {rec.host}:{rec.port}  ({rec.ptype})  {rec.ms}ms{active}",
                         font=("Consolas", 11), anchor="w").pack(side="left", padx=10, pady=6)
            ctk.CTkButton(row, text="Use", width=60, height=24,
                          command=lambda r=rec: self._use_one(r)).pack(side="right", padx=8)

    def _use_one(self, rec: ProxyRecord) -> None:
        self.pool.set_active(rec); self._refresh_proxy_ui(); self._update_pill()
        self._say(f"✔ Manual select → {rec.label()}")

    def _update_pill(self) -> None:
        a = self.pool.active
        self.proxy_pill.configure(text=f"● {a.label()}" if a else "● DIRECT (no proxy)")

    # ================= TAB 3: VAULT =================
    def _build_tab_vault(self) -> None:
        f = self.tabs.tab("🔐 Vault")
        info = self.vault.info()
        ctk.CTkLabel(f, text=f"🔐 Encrypted Vault  •  {info['used_gb']:.1f} GB / {info['quota_gb']} GB  •  AES-256",
                     font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=10, pady=(8, 4))
        ctk.CTkLabel(f, text="Vault = software ka apna storage. C: drive par jagah NAHI lega. Sab kuch encrypted container me.",
                     font=("Segoe UI", 11), text_color="#94a3b8").pack(anchor="w", padx=10)
        self.vault_list = ctk.CTkScrollableFrame(f, fg_color=THEME["panel"], height=300)
        self.vault_list.pack(fill="both", expand=True, padx=10, pady=8)
        self._refresh_vault_ui()

    def _refresh_vault_ui(self) -> None:
        for w in self.vault_list.winfo_children():
            w.destroy()
        for item in self.vault.list_files():
            row = ctk.CTkFrame(self.vault_list, fg_color="#0a0e14")
            row.pack(fill="x", pady=2, padx=4)
            ctk.CTkLabel(row, text=f"🔒 {item['name']}  •  {item['size_mb']:.1f} MB",
                         font=("Segoe UI", 11), anchor="w").pack(side="left", padx=10, pady=6)
            ctk.CTkButton(row, text="Export", width=70, height=24,
                          command=lambda n=item['name']: self._export(n)).pack(side="right", padx=8)
        if not self.vault.list_files():
            ctk.CTkLabel(self.vault_list, text="Vault khaali hai — download karke yahan save hoga.",
                         text_color="#64748b").pack(pady=20)

    def _export(self, name: str) -> None:
        dest = filedialog.askdirectory()
        if dest:
            self.vault.export_file(name, Path(dest))
            self._say(f"📤 {name} export ho gaya.")

    # ================= TAB 4: SETTINGS =================
    def _build_tab_settings(self) -> None:
        f = self.tabs.tab("⚙ Settings")
        ctk.CTkLabel(f, text="Security & Connection", font=("Segoe UI", 14, "bold")).pack(anchor="w", padx=10, pady=(10, 4))
        for key, label in [("verify_tls", "TLS certificate verify (hamesha ON rakhein)"),
                            ("kill_switch", "Kill-switch: proxy fail ho to download roko"),
                            ("dns_leak_guard", "DNS leak protection"),
                            ("auto_retry", "Failed chunk auto-retry (5x)")]:
            var = tk.BooleanVar(value=self.cfg.get(key, True))
            ctk.CTkSwitch(f, text=label, variable=var, font=("Segoe UI", 12),
                          command=lambda k=key, v=var: self.cfg.set(k, v.get())).pack(anchor="w", padx=14, pady=4)
        ctk.CTkLabel(f, text="☁ Cloud (Gmail Sync) — apna Firebase project", font=("Segoe UI", 13, "bold")).pack(anchor="w", padx=14, pady=(14, 4))
        for key, label in [("firebase_api_key", "Firebase Web API key"),
                            ("firebase_project_id", "Firebase project id"),
                            ("google_client_id", "Google OAuth client id (Gmail button ke liye)"),
                            ("google_client_secret", "Google OAuth client secret")]:
            val = str(self.cfg.get(key, "") or "")
            box = ctk.CTkEntry(f, width=460, placeholder_text=label)
            box.pack(anchor="w", padx=14, pady=3)
            if val: box.insert(0, val)
            box.bind("<KeyRelease>", lambda e, k=key, b=box: self.cfg.set(k, b.get().strip()))
        ctk.CTkLabel(f, text="console.firebase.google.com → Project settings → Web app → config",
                     text_color="#64748b", font=("Segoe UI", 10)).pack(anchor="w", padx=14)
        ctk.CTkLabel(f, text="Connections per file: 8   •   Chunk: 4 MB   •   Timeout: 30s",
                     text_color="#64748b", font=("Segoe UI", 11)).pack(anchor="w", padx=14, pady=10)
        ctk.CTkLabel(f, text="⚠ GitHub / build ki koi detail software me NAHI hai — woh sirf aapke liye guide me hai.",
                     text_color="#fbbf24", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=14)

    # ================= TAB 5: CLOUD (Gmail + cross-device) =================
    def _build_tab_cloud(self) -> None:
        f = self.tabs.tab("☁ Cloud")
        logged = bool(self.cloud_auth.account)
        ctk.CTkLabel(f, text=("☁ " + self.cloud_auth.account.email if logged else "☁ Gmail se Login karein"),
                     font=("Segoe UI", 14, "bold")).pack(anchor="w", padx=10, pady=(10, 2))
        ctk.CTkLabel(f, text="Aik Gmail = PC + Laptop + Mobile sab par same Vault, Proxies aur Settings.",
                     text_color="#94a3b8", font=("Segoe UI", 11)).pack(anchor="w", padx=10)
        row = ctk.CTkFrame(f, fg_color="transparent"); row.pack(fill="x", padx=10, pady=10)
        if not logged:
            ctk.CTkButton(row, text="🎉 Register (naya account)", fg_color="#059669",
                          command=self._cloud_register).pack(side="left", padx=(0, 8))
            ctk.CTkButton(row, text="🔓 Login (purana account)", fg_color="#0ea5e9",
                          command=self._cloud_login).pack(side="left", padx=8)
            ctk.CTkButton(row, text="G with Gmail", fg_color="#4285F4",
                          command=self._cloud_google).pack(side="left", padx=8)
        else:
            ctk.CTkButton(row, text="☁ Sync Now", fg_color="#059669",
                          command=self._cloud_sync_now).pack(side="left", padx=(0, 8))
            ctk.CTkButton(row, text="📥 Is Device Par Wapas Lao", fg_color="#7c3aed",
                          command=self._cloud_restore).pack(side="left", padx=8)
            ctk.CTkButton(row, text="📤 .mvault File Banao", fg_color="#475569",
                          command=self._cloud_export_file).pack(side="left", padx=8)
            ctk.CTkButton(row, text="Logout", fg_color="#475569",
                          command=self._cloud_logout).pack(side="left", padx=8)
        ctk.CTkLabel(f, text="Login secure: Argon2id hash • cloud par AES-256-GCM (zero-knowledge) • logout ke baad data delete NAHI hota.",
                     text_color="#34d399", font=("Segoe UI", 11)).pack(anchor="w", padx=12)

    def _cloud_register(self) -> None:
        import tkinter.simpledialog as sd
        email = sd.askstring("Cloud Register", "Apna Gmail:", parent=self)
        name = sd.askstring("Cloud Register", "Aapka naam:", parent=self)
        pw = sd.askstring("Cloud Register", "Password (min 8):", parent=self, show="•")
        if not (email and pw):
            return
        try:
            self.cloud.unlock(pw)
            acc = self.cloud_auth.register(email, pw, name or email)
            self.cloud.register_device()
            self.cloud.push(force=True)
            self.cloud.start_auto()
            self._say(f"🎉 Account ban gaya: {acc.email} — cloud storage active")
            self._build_tab_cloud()
        except Exception as e:
            messagebox.showerror("Cloud Register", str(e))

    def _cloud_login(self) -> None:
        import tkinter.simpledialog as sd
        email = sd.askstring("Cloud Login", "Apna Gmail:", parent=self)
        pw = sd.askstring("Cloud Login", "Password:", parent=self, show="•")
        if not (email and pw):
            return
        try:
            self.cloud.unlock(pw)
            acc = self.cloud_auth.login(email, pw)
            self.cloud.register_device()
            self.cloud.pull()
            self.cloud.start_auto()
            self._say(f"✔ Welcome {acc.name} — data cloud se restore ho gaya")
            self._build_tab_cloud()
        except Exception as e:
            messagebox.showerror("Cloud Login", str(e))

    def _cloud_google(self) -> None:
        from tkinter import messagebox as mb
        client_id = str(self.cfg.get("google_client_id", "") or "")
        client_secret = str(self.cfg.get("google_client_secret", "") or "")
        if not client_id:
            mb.showinfo("Gmail sign-in", "Settings tab me Google OAuth client id/secret daalo.")
            return
        def opener(flow):
            return flow.run_local_server(port=0, prompt="consent")
        try:
            acc = self.cloud_auth.login_google(client_id, client_secret, opener)
            self.cloud.register_device(); self.cloud.pull(); self.cloud.start_auto()
            self._say(f"✔ Gmail login: {acc.email}")
            self._build_tab_cloud()
        except Exception as e:
            messagebox.showerror("Gmail", str(e))

    def _cloud_sync_now(self) -> None:
        def run():
            try:
                self.cloud.push(); self.events.put(("vault", None))
            except Exception as e:
                self.cloud.queue_offline()
                self.events.put(("say", f"📴 Offline queue: {e}"))
        threading.Thread(target=run, daemon=True).start()

    def _cloud_restore(self) -> None:
        def run():
            try: self.cloud.pull(); self.events.put(("vault", None))
            except Exception as e: self.events.put(("say", f"⚠ Restore fail: {e}"))
        threading.Thread(target=run, daemon=True).start()

    def _cloud_export_file(self) -> None:
        dest = filedialog.askdirectory(title=".mvault file kahan banayein?")
        if dest:
            self.cloud.download_to_device(Path(dest))

    def _cloud_logout(self) -> None:
        self.cloud.stop_auto()
        self.cloud_auth.logout()          # cloud data safe rehta hai
        self._say("🔒 Logout — cloud ka data safe para hai.")
        self._build_tab_cloud()

    # ================= EVENT LOOP =================
    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "say":
                    self._say(payload)
                elif kind == "proxies":
                    self._refresh_proxy_ui(); self._update_pill()
                elif kind == "preview_ready":
                    info, solo = payload
                    self._preview_info = info
                    can = info["kind"] in ("image", "video", "audio", "doc")
                    self.preview_lbl.configure(
                        text=f"📄 {info['name']}  •  {human_size(info['size'])}  •  "
                             + ("preview ready" if can else "is type ka preview nahi (download karein)"),
                        text_color=THEME["mint"])
                    self.preview_btn.configure(state="normal" if can else "disabled")
                    if can and solo and self.auto_preview.get():
                        self._open_preview()
                elif kind == "preview_fail":
                    self._last_probe = ""
                    self._preview_info = None
                    self.preview_lbl.configure(text=f"⚠ {payload}", text_color="#f87171")
                elif kind == "progress":
                    job, frac = payload
                    if hasattr(job, "_ui") and job._ui:
                        _, bar, lbl = job._ui
                        bar.set(max(0.0, min(1.0, frac)))
                        spd = f"  •  {human_size(int(job.speed))}/s" if job.speed else ""
                        lbl.configure(text=f"📦 {job.name or job.link.file_id[:12]}  •  "
                                           f"{job.state}  •  {frac*100:.0f}%{spd}")
                elif kind == "vault":
                    self._refresh_vault_ui()
        except queue.Empty:
            pass
        # countdown tick
        if self.pool.auto_enabled and self.pool.next_rotation:
            from datetime import datetime
            left = (self.pool.next_rotation - datetime.now()).total_seconds()
            if left < 0: left = 0
            h, m, s = int(left // 3600), int(left % 3600 // 60), int(left % 60)
            try: self.count_label.configure(text=f"⏳ next: {h:02d}:{m:02d}:{s:02d}")
            except Exception: pass
        self.after(500, self._poll_events)

    def _say(self, msg: str) -> None:
        try: self.status.configure(text=msg)
        except Exception: pass
        log.info(msg)


def main() -> None:
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("MegaVaultPro.2.6")
        except Exception:
            pass
    App().mainloop()


if __name__ == "__main__":
    main()
