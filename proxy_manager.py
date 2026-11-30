"""
proxy_manager.py — Highly-secure proxy pool with auto-rotation.
• .txt import:  ip:port  |  ip:port:user:pass  |  http://...  |  socks5://...
• Manual switch + Auto-rotate timer: 30 min → 24 hours (1440 min)
• Proxies encrypted at rest (Fernet AES-128) — plain me kabhi save nahi hote.
• Kill-switch hook + latency test + dead cleanup.
"""
from __future__ import annotations
import re, time, threading, socket
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable
from concurrent.futures import ThreadPoolExecutor

import requests

from security import SecureConfig

MIN_INTERVAL = 30      # minutes (aapki requirement)
MAX_INTERVAL = 1440    # 24 hours
TEST_URL = "https://api.ipify.org?format=json"

LINE_RE = re.compile(
    r"^(?:(?P<scheme>https?|socks5h?|socks4)://)?"
    r"(?P<host>[A-Za-z0-9._\-]+):(?P<port>\d{1,5})"
    r"(?::(?P<user>[^:]+):(?P<pw>.+))?$"
)


@dataclass
class ProxyRecord:
    host: str
    port: int
    username: str = ""
    password: str = ""
    ptype: str = "http"          # http | https | socks5 | socks4
    status: str = "unknown"      # unknown | alive | dead
    ms: int = 0
    fails: int = 0
    last_ok: str = ""

    def label(self) -> str:
        return f"{self.ptype}://{self.host}:{self.port}"

    def requests_dict(self) -> dict:
        auth = f"{self.username}:{self.password}@" if self.username else ""
        url = f"{self.ptype}://{auth}{self.host}:{self.port}"
        return {"http": url, "https": url}

    def to_line(self) -> str:
        base = f"{self.host}:{self.port}"
        if self.username:
            base += f":{self.username}:{self.password}"
        return base if self.ptype in ("http", "https") else f"{self.ptype}://{base}"


class ProxyPool:
    """Thread-safe pool. Auto-rotate background scheduler included."""

    def __init__(self, cfg: SecureConfig, auto_save: bool = True) -> None:
        self.cfg = cfg
        self.auto_save = auto_save
        self._lock = threading.RLock()
        self.records: list[ProxyRecord] = []
        self.active: ProxyRecord | None = None
        self.auto_enabled: bool = bool(cfg.get("auto_rotate", False))
        self.interval_minutes: int = int(cfg.get("rotate_minutes", 60))
        self.interval_minutes = max(MIN_INTERVAL, min(MAX_INTERVAL, self.interval_minutes))
        self.next_rotation: datetime | None = None
        self._timer: threading.Timer | None = None
        self._on_rotate: Callable | None = None
        self._load_encrypted()

    # ---------- persistence (encrypted) ----------
    def _load_encrypted(self) -> None:
        try:
            lines: list[str] = self.cfg.get_secret_list("proxies_enc")
            for ln in lines:
                rec = self._parse_line(ln)
                if rec:
                    self.records.append(rec)
            idx = int(self.cfg.get("active_idx", -1))
            if 0 <= idx < len(self.records):
                self.active = self.records[idx]
        except Exception:
            self.records = []

    def _persist(self) -> None:
        if not self.auto_save:
            return
        with self._lock:
            self.cfg.set_secret_list("proxies_enc", [r.to_line() for r in self.records])
            try:
                idx = self.records.index(self.active) if self.active else -1
            except ValueError:
                idx = -1
            self.cfg.set("active_idx", idx)
            self.cfg.set("auto_rotate", self.auto_enabled)
            self.cfg.set("rotate_minutes", self.interval_minutes)

    # ---------- .txt import ----------
    @staticmethod
    def _parse_line(raw: str) -> ProxyRecord | None:
        s = raw.strip()
        if not s or s.startswith("#"):
            return None
        m = LINE_RE.match(s)
        if not m:
            return None
        scheme = (m.group("scheme") or "http").lower().replace("socks5h", "socks5")
        return ProxyRecord(host=m.group("host"), port=int(m.group("port")),
                           username=m.group("user") or "", password=m.group("pw") or "",
                           ptype=scheme)

    def load_txt_file(self, path: Path) -> int:
        text = Path(path).read_text(encoding="utf-8", errors="ignore")
        return self.load_txt_text(text)

    def load_txt_text(self, text: str) -> int:
        added, seen = 0, {(r.host, r.port) for r in self.records}
        with self._lock:
            for raw in text.splitlines():
                rec = self._parse_line(raw)
                if rec and (rec.host, rec.port) not in seen:
                    seen.add((rec.host, rec.port))
                    self.records.append(rec); added += 1
            if self.active is None and self.records:
                self.active = self.records[0]
            self._persist()
        return added

    # ---------- testing ----------
    def _probe(self, rec: ProxyRecord, timeout: int = 8) -> None:
        t0 = time.perf_counter()
        try:
            r = requests.get(TEST_URL, proxies=rec.requests_dict(),
                             timeout=timeout, verify=True)
            ok = r.status_code == 200
        except Exception:
            ok = False
        ms = int((time.perf_counter() - t0) * 1000)
        with self._lock:
            rec.ms = ms
            if ok:
                rec.status, rec.fails = "alive", 0
                rec.last_ok = datetime.now().isoformat(timespec="seconds")
            else:
                rec.fails += 1
                rec.status = "dead" if rec.fails >= 2 else "unknown"
        self._persist()

    def test_all(self, timeout: int = 8, workers: int = 20) -> None:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(lambda r: self._probe(r, timeout), list(self.records)))

    # ---------- switching ----------
    def set_active(self, rec: ProxyRecord) -> None:
        with self._lock:
            self.active = rec
            self._persist()

    def rotate(self, manual: bool = False) -> ProxyRecord | None:
        with self._lock:
            alive = [r for r in self.records if r.status != "dead"]
            cands = alive or self.records
            if not cands:
                self.active = None
                return None
            if len(cands) == 1:
                self.active = cands[0]
            else:
                i = cands.index(self.active) if self.active in cands else -1
                self.active = cands[(i + 1) % len(cands)]
            self._persist()
            return self.active

    def clear_dead(self) -> int:
        with self._lock:
            before = len(self.records)
            self.records = [r for r in self.records if r.status != "dead"]
            if self.active and self.active.status == "dead":
                self.active = self.records[0] if self.records else None
            self._persist()
            return before - len(self.records)

    def mark_current_failed(self) -> None:
        """Kill-switch: current proxy fail → foran next alive par jump."""
        with self._lock:
            if self.active:
                self.active.fails += 1
                self.active.status = "dead" if self.active.fails >= 2 else "unknown"
        self.rotate()

    @property
    def requests_proxies(self) -> dict | None:
        return self.active.requests_dict() if self.active else None

    # ---------- auto-rotate scheduler (30 min – 24 h) ----------
    def set_interval(self, minutes: int, on_rotate: Callable | None = None) -> None:
        minutes = max(MIN_INTERVAL, min(MAX_INTERVAL, int(minutes)))
        with self._lock:
            self.interval_minutes = minutes
            if on_rotate:
                self._on_rotate = on_rotate
            self._persist()
        if self.auto_enabled:
            self._arm()

    def set_auto(self, enabled: bool, on_rotate: Callable | None = None) -> None:
        if on_rotate:
            self._on_rotate = on_rotate
        self.auto_enabled = bool(enabled)
        self._persist()
        if enabled:
            self._arm()
        else:
            self._disarm()

    def resume_schedule(self, on_rotate: Callable | None = None) -> None:
        if on_rotate:
            self._on_rotate = on_rotate
        if self.auto_enabled and self.records:
            self._arm()

    def _arm(self) -> None:
        self._disarm()
        delay = self.interval_minutes * 60
        self.next_rotation = datetime.now() + timedelta(seconds=delay)
        self._timer = threading.Timer(delay, self._fire)
        self._timer.daemon = True
        self._timer.start()

    def _disarm(self) -> None:
        self.next_rotation = None
        if self._timer:
            try: self._timer.cancel()
            except Exception: pass
            self._timer = None

    def _fire(self) -> None:
        rec = self.rotate()
        if self._on_rotate:
            try: self._on_rotate(rec)
            except Exception: pass
        if self.auto_enabled:   # re-arm forever
            self._arm()
