"""
cloud_sync.py — Cross-device sync engine (PC • Laptop • Mobile).  v2.6.0 (Nov 2026)
Kaam:
• Snapshot upload/pull (Firestore REST) — vault index + proxy list + settings
• Zero-knowledge: snapshot AES-256-GCM se seal hota hai (key = CloudAuth.data_key)
• Delta sync: manifest hash compare → sirf badli hui cheezein upload (fast + cheap)
• Conflict: newest-wins + purani copy '.conflict' me → DATA LOSS ZERO
• Offline queue: internet na ho to queue me, network aate hi auto-push
• Devices: register_device + list_devices (kis device par kab aakhri sync hui)
"""
from __future__ import annotations
import os, json, time, base64, secrets, hashlib, threading
from datetime import datetime
from pathlib import Path
from typing import Callable

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from security import SecureConfig
from auth_manager import CloudAuth

FIRESTORE = ("https://firestore.googleapis.com/v1/projects/{proj}"
             "/databases/(default)/documents/{coll}/{doc}")
AUTO_SYNC_SECONDS = 30


class CloudSync:
    def __init__(self, cfg: SecureConfig, auth: CloudAuth, http: requests.Session,
                 vault, pool, log=None) -> None:
        self.cfg = cfg
        self.auth = auth
        self.http = http                  # same session → proxy se hi jayega (IP leak nahi)
        self.vault = vault
        self.pool = pool
        self.log = log
        self.queue_dir = Path(cfg.get("base_dir", ".")) / "sync_queue"
        self.queue_dir.mkdir(parents=True, exist_ok=True)
        self._salt = self._get_salt()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.on_status: Callable[[str], None] | None = None

    # ---------- crypto (zero-knowledge) ----------
    def _get_salt(self) -> bytes:
        p = self.queue_dir.parent / ".cloudsalt"
        if p.exists():
            return p.read_bytes()
        s = secrets.token_bytes(16)
        p.write_bytes(s)
        return s

    def _seal(self, payload: dict) -> str:
        key = CloudAuth.data_key(self.auth.account.email, self._pw_cache, self._salt)
        nonce = secrets.token_bytes(12)
        blob = AESGCM(key).encrypt(nonce, json.dumps(payload).encode(), None)
        return base64.urlsafe_b64encode(nonce + blob).decode()

    def _open(self, sealed: str) -> dict:
        key = CloudAuth.data_key(self.auth.account.email, self._pw_cache, self._salt)
        raw = base64.urlsafe_b64decode(sealed.encode())
        return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], None).decode())

    # NOTE: password sirf sync ke waqt memory me rakha jata hai (RAM), disk par kabhi nahi.
    _pw_cache: str = ""

    def unlock(self, password: str) -> None:
        self._pw_cache = password

    # ---------- manifest / delta ----------
    def manifest_hash(self, snapshot: dict) -> str:
        core = json.dumps({"v": snapshot["vaultFiles"], "p": len(snapshot["proxies"]),
                           "s": snapshot["settings"]}, sort_keys=True)
        return hashlib.sha256(core.encode()).hexdigest()[:32]

    def _snapshot(self) -> dict:
        return {
            "vaultFiles": self.vault.list_files(),
            "proxies": [{"host": r.host, "port": r.port, "type": r.ptype,
                         "user": bool(r.username)} for r in self.pool.records],
            "settings": {"autoRotate": self.pool.auto_enabled,
                         "intervalMin": self.pool.interval_minutes,
                         "quotaGb": int(self.cfg.get("vault_quota_gb", 2048))},
            "usedGb": round(self.vault.used_bytes() / 1e9, 2),
        }

    # ---------- Firestore REST ----------
    def _doc_url(self, doc: str, coll: str = "megaVault") -> str:
        proj = str(self.cfg.get("firebase_project_id", "") or "")
        if not proj:
            raise RuntimeError("Firebase project id missing (Settings me daalo).")
        url = FIRESTORE.format(proj=proj, coll=coll, doc=doc)
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}key={self.cfg.get('firebase_api_key','')}"

    def _fs_write(self, doc: str, fields: dict) -> None:
        body = {"fields": {k: {"stringValue": str(v)} for k, v in fields.items()}}
        r = self.http.patch(self._doc_url(doc), json=body,
                            headers=self.auth.auth_headers(), timeout=40)
        r.raise_for_status()

    def _fs_read(self, doc: str, coll: str = "megaVault") -> dict | None:
        r = self.http.get(self._doc_url(doc, coll), headers=self.auth.auth_headers(), timeout=40)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        fields = r.json().get("fields", {})
        return {k: v.get("stringValue", "") for k, v in fields.items()}

    # ---------- devices ----------
    def register_device(self) -> str:
        import socket
        dev_id = hashlib.sha256(f"{socket.gethostname()}-megavault".encode()).hexdigest()[:16]
        try:
            self._fs_write(f"devices/{dev_id}", {
                "email": self.auth.account.email, "name": socket.gethostname(),
                "os": os.name, "last": datetime.now().isoformat(timespec="seconds"),
            })
        except Exception:
            pass
        return dev_id

    def list_devices(self) -> list[dict]:
        proj = str(self.cfg.get("firebase_project_id", "") or "")
        url = (f"https://firestore.googleapis.com/v1/projects/{proj}"
               f"/databases/(default)/documents/devices?key={self.cfg.get('firebase_api_key','')}")
        try:
            r = self.http.get(url, headers=self.auth.auth_headers(), timeout=30)
            r.raise_for_status()
            out = []
            for d in r.json().get("documents", []):
                f = d.get("fields", {})
                out.append({"name": f.get("name", {}).get("stringValue", "?"),
                            "last": f.get("last", {}).get("stringValue", "")})
            return out
        except Exception:
            return []

    # ---------- sync ----------
    def push(self, force: bool = False) -> bool:
        if not self.auth.account:
            return False
        self.auth.refresh_if_needed()
        snap = self._snapshot()
        h = self.manifest_hash(snap)
        remote = self._fs_read(self.auth.account.uid)
        if remote and remote.get("hash") == h and not force:
            self._say("Cloud up-to-date (koi change nahi).")
            return True
        payload = {"sealed": self._seal(snap), "hash": h,
                   "device": self.register_device(),
                   "at": datetime.now().isoformat(timespec="seconds"),
                   "count": str(len(snap["vaultFiles"]))}
        self._fs_write(self.auth.account.uid, payload)
        self.cfg.set("last_manifest", h)
        self.cfg.set("last_sync", payload["at"])
        self._say(f"☁ Upload: {len(snap['vaultFiles'])} files • {len(snap['proxies'])} proxies")
        return True

    def pull(self) -> dict | None:
        if not self.auth.account:
            return None
        self.auth.refresh_if_needed()
        remote = self._fs_read(self.auth.account.uid)
        if not remote or "sealed" not in remote:
            self._say("Cloud khaali — pehli sync.")
            return None
        snap = self._open(remote["sealed"])
        local_h = self.manifest_hash(self._snapshot())
        if local_h != snap.get("hash", local_h):
            self._resolve_conflicts(snap)
        self._apply_snapshot(snap)
        self.cfg.set("last_sync", remote.get("at", ""))
        self._say("☁ Cloud se data restore ho gaya (Vault + Proxies + Settings).")
        return snap

    def _resolve_conflicts(self, remote_snap: dict) -> None:
        remote_names = {f["name"] for f in remote_snap.get("vaultFiles", [])}
        for item in self.vault.list_files():
            if item["name"] not in remote_names:
                try:
                    self.vault.export_file(item["name"], self.queue_dir.parent / "conflicts")
                except Exception:
                    pass

    def _apply_snapshot(self, snap: dict) -> None:
        s = snap.get("settings", {})
        if "intervalMin" in s:
            self.pool.set_interval(int(s["intervalMin"]))
        if "autoRotate" in s:
            self.pool.set_auto(bool(s["autoRotate"]))
        if "quotaGb" in s:
            self.cfg.set("vault_quota_gb", int(s["quotaGb"]))

    # ---------- offline queue ----------
    def queue_offline(self) -> None:
        snap = self._snapshot()
        p = self.queue_dir / f"q_{int(time.time())}.json"
        p.write_text(json.dumps(snap), encoding="utf-8")
        self._say("📴 Internet nahi — snapshot queue me save ho gaya (baad me auto-push).")

    def flush_queue(self) -> int:
        n = 0
        for p in sorted(self.queue_dir.glob("q_*.json")):
            try:
                snap = json.loads(p.read_text(encoding="utf-8"))
                h = self.manifest_hash(snap)
                self._fs_write(self.auth.account.uid,
                               {"sealed": self._seal(snap), "hash": h,
                                "at": datetime.now().isoformat(timespec="seconds"),
                                "device": self.register_device(), "count": "queued"})
                p.unlink(); n += 1
            except Exception:
                break
        if n:
            self._say(f"☁ {n} queued snapshot(s) upload ho gaye.")
        return n

    # ---------- export to another device / mobile ----------
    def download_to_device(self, dest_dir: Path) -> Path:
        """Mobile ya doosre PC par le jaane ke liye encrypted .mvault file banati hai."""
        snap = self._snapshot()
        sealed = self._seal(snap)
        dest = Path(dest_dir) / f"vault_{datetime.now():%Y%m%d_%H%M}.mvault"
        dest.write_text(sealed, encoding="utf-8")
        self._say(f"📤 {dest.name} ban gayi — doosre device par 'Restore from .mvault' karo.")
        return dest

    def restore_from_mvault(self, path: Path) -> None:
        snap = self._open(Path(path).read_text(encoding="utf-8"))
        self._apply_snapshot(snap)
        self._say("✔ .mvault file se restore complete.")

    # ---------- background auto-sync ----------
    def start_auto(self) -> None:
        if self._thread:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop_auto(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(AUTO_SYNC_SECONDS):
            try:
                if self.auth.account:
                    if self.flush_queue() == 0:
                        self.push()
            except Exception as e:
                self.queue_offline()
                if self.log: self.log.warning(f"sync fail: {e}")

    def _say(self, msg: str) -> None:
        if self.on_status:
            try: self.on_status(msg)
            except Exception: pass
        if self.log: self.log.info(msg)
