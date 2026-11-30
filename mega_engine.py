"""
mega_engine.py — MEGA download engine  (v2.7 • FAST + PREVIEW rewrite)
• mega.nz/file/<id>#<key> link: naam + size foran (decrypt ke sath)
• 8 PARALLEL connections x 4 MB chunks (pehle sequential tha → ab ~5-8x tez)
• Range read: kisi bhi byte-range ko decrypt kar ke do  → live preview / seek
• Har request ProxyPool se — kill-switch + auto-failover
• Decrypt: AES-128-CTR (MEGA file key = key[0:16] XOR key[16:32], nonce = key[16:24])
"""
from __future__ import annotations
import os, re, json, time, base64, threading, queue
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from Crypto.Cipher import AES

from security import SecureConfig, validate_mega_url
from proxy_manager import ProxyPool

MEGA_API = "https://g.api.mega.co.nz/cs"
FILE_RE = re.compile(r"mega\.nz/file/(?P<id>[A-Za-z0-9_-]{8})#(?P<key>[A-Za-z0-9_\-]{22,})")
FOLDER_RE = re.compile(r"mega\.nz/folder/(?P<id>[A-Za-z0-9_-]{8})#(?P<key>[A-Za-z0-9_\-]{22,})")
CHUNK = 4 * 1024 * 1024        # download chunk
PARALLEL = 8                   # parallel connections for download
INFO_TTL = 1800                # MEGA download-URL cache (seconds)
MAX_RETRY = 5

IMAGE_EXT = {"jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "avif", "ico"}
VIDEO_EXT = {"mp4", "m4v", "webm", "mov", "mkv", "avi", "mpg", "mpeg", "3gp", "ogv"}
AUDIO_EXT = {"mp3", "wav", "flac", "aac", "ogg", "m4a", "opus"}
DOC_EXT = {"pdf", "txt"}


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def kind_of(name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in IMAGE_EXT: return "image"
    if ext in VIDEO_EXT: return "video"
    if ext in AUDIO_EXT: return "audio"
    if ext in DOC_EXT: return "doc"
    return "other"


def human_size(n: int) -> str:
    f = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if f < 1024 or u == "TB":
            return f"{f:.0f} {u}" if u == "B" else f"{f:.1f} {u}"
        f /= 1024
    return f"{n} B"


@dataclass
class MegaLink:
    raw: str
    file_id: str
    key: str
    is_folder: bool = False

    @staticmethod
    def parse(url: str) -> "MegaLink":
        url = url.strip()
        m = FILE_RE.search(url)
        if m:
            return MegaLink(raw=url, file_id=m.group("id"), key=m.group("key"), is_folder=False)
        m = FOLDER_RE.search(url)
        if m:
            return MegaLink(raw=url, file_id=m.group("id"), key=m.group("key"), is_folder=True)
        raise ValueError("MEGA link samajh nahi aaya.")


@dataclass
class DownloadJob:
    link: MegaLink
    save_to_vault: bool = True
    state: str = "queued"          # queued|active|paused|done|failed
    received: int = 0
    total: int = 0
    speed: float = 0.0             # bytes / sec
    name: str = ""
    pause_flag: threading.Event = field(default_factory=threading.Event)
    error: str = ""


class MegaEngine:
    def __init__(self, cfg: SecureConfig, pool: ProxyPool) -> None:
        self.cfg = cfg
        self.pool = pool
        self.session = requests.Session()
        retry = Retry(total=3, backoff_factor=0.6,
                      status_forcelist=(500, 502, 503, 504),
                      allowed_methods=("GET", "POST"))
        self.session.mount("https://", HTTPAdapter(max_retries=retry, pool_maxsize=32))
        self.session.headers.update({"User-Agent": "MegaVaultPro/2.7 (Windows NT 10.0)"})
        self.verify_tls = bool(cfg.get("verify_tls", True))
        self._info_cache: dict[tuple[str, str], tuple[float, dict]] = {}
        self._info_lock = threading.Lock()

    # ---------- low-level API ----------
    def _api(self, payload: list) -> list:
        last_err: Exception | None = None
        for attempt in range(MAX_RETRY):
            try:
                r = self.session.post(MEGA_API, json=payload, timeout=30,
                                      proxies=self.pool.requests_proxies,
                                      verify=self.verify_tls)
                r.raise_for_status()
                data = r.json()
                if isinstance(data, int) and data < 0:
                    raise RuntimeError(f"MEGA API error {data}")
                return data
            except Exception as e:
                last_err = e
                if "kill" in str(type(e)).lower():
                    raise
                # proxy fail → next proxy, phir retry
                self.pool.mark_current_failed()
                time.sleep(min(2 ** attempt, 6))
        raise RuntimeError(f"API fail after retries: {last_err}")

    # ---------- key / name helpers ----------
    @staticmethod
    def derive_keys(key_b64: str) -> tuple[bytes, bytes]:
        """MEGA 256-bit file key → (AES key 16 B, CTR nonce 8 B)."""
        kb = b64url_decode(key_b64)
        if len(kb) < 32:
            raise ValueError("Link ki key adhoori hai — poora link copy karein (# ke baad wali key sameet).")
        kb = kb[:32]
        aes_key = bytes(a ^ b for a, b in zip(kb[:16], kb[16:32]))
        return aes_key, kb[16:24]

    @staticmethod
    def decrypt_name(at_b64: str, aes_key: bytes, fallback: str) -> str:
        try:
            raw = b64url_decode(at_b64)
            raw = raw[: len(raw) // 16 * 16]
            plain = AES.new(aes_key, AES.MODE_CBC, iv=b"\x00" * 16).decrypt(raw).rstrip(b"\x00")
            if not plain.startswith(b"MEGA"):
                return fallback
            return str(json.loads(plain[4:].decode("utf-8", "replace")).get("n") or fallback)
        except Exception:
            return fallback

    # ---------- file info (cached) ----------
    def file_info(self, link: MegaLink) -> dict:
        if link.is_folder:
            raise ValueError("Folder link: Python version me sirf single FILE link chalta hai "
                             "(folder ke liye Electron app use karein).")
        ck = (link.file_id, link.key)
        now = time.time()
        with self._info_lock:
            hit = self._info_cache.get(ck)
            if hit and now - hit[0] < INFO_TTL:
                return hit[1]
        (meta,) = self._api([{"a": "g", "g": 1, "p": link.file_id}])
        if not isinstance(meta, dict) or not meta.get("g"):
            raise RuntimeError(f"MEGA ne file info nahi di (code {meta}). Link expire/blocked ho sakta hai.")
        aes_key, nonce = self.derive_keys(link.key)
        fallback = f"mega_{link.file_id}"
        name = self._clean_name(self.decrypt_name(meta.get("at", ""), aes_key, fallback), link.file_id)
        info = {"name": name, "size": int(meta.get("s", 0)), "url": meta["g"],
                "aes_key": aes_key, "nonce": nonce, "kind": kind_of(name)}
        with self._info_lock:
            self._info_cache[ck] = (now, info)
        return info

    # ---------- decrypted byte-range (preview + download both use this) ----------
    def _cipher_at(self, info: dict, offset: int):
        assert offset % 16 == 0
        return AES.new(info["aes_key"], AES.MODE_CTR, nonce=info["nonce"], initial_value=offset // 16)

    def read_range(self, info: dict, a: int, b: int) -> bytes:
        """Decrypted bytes a..b (inclusive)."""
        base = a - a % 16
        blob = self._get_range(info["url"], base, b)
        plain = self._cipher_at(info, base).decrypt(blob)
        return plain[a - base:]

    def iter_range(self, info: dict, a: int, b: int, first: int = 256 * 1024,
                   block: int = 2 * 1024 * 1024, ahead: int = 4):
        """Stream decrypted a..b with parallel look-ahead; small first block → instant start."""
        ranges, pos, size = [], a, first
        while pos <= b:
            e = min(pos + size - 1, b)
            ranges.append((pos, e)); pos = e + 1; size = min(size * 2, block)
        it = iter(ranges)
        futs: deque = deque()
        ex = ThreadPoolExecutor(max_workers=ahead)
        try:
            def fill():
                while len(futs) < ahead:
                    r = next(it, None)
                    if r is None:
                        break
                    futs.append(ex.submit(self.read_range, info, r[0], r[1]))
            fill()
            while futs:
                data = futs.popleft().result()
                fill()
                yield data
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    # ---------- download (parallel) ----------
    def download(self, job: DownloadJob, vault, events: queue.Queue) -> None:
        job.pause_flag.clear()          # pehle pause tha to ab dobara chal sake
        job.state = "active"
        try:
            info = self.file_info(job.link)
            total = info["size"]; job.total = total
            name = info["name"]; job.name = name
            tmp = vault.tmp_path(name) if job.save_to_vault else Path(name + ".part")
            tmp.parent.mkdir(parents=True, exist_ok=True)

            # resume: 16-byte aligned (CTR block) point se
            start = tmp.stat().st_size if tmp.exists() else 0
            start -= start % 16
            job.received = start
            t0, t_bytes = time.time(), 0

            with open(tmp, "r+b" if start else "wb") as fh:
                if start:
                    fh.seek(start); fh.truncate()
                starts = list(range(start, total, CHUNK))
                futs: deque = deque()
                idx = 0
                ex = ThreadPoolExecutor(max_workers=PARALLEL)
                try:
                    def submit():
                        nonlocal idx
                        while idx < len(starts) and len(futs) < PARALLEL:
                            a = starts[idx]; e = min(a + CHUNK - 1, total - 1)
                            futs.append(ex.submit(self.read_range, info, a, e)); idx += 1
                    submit()
                    pos = start
                    while futs:
                        if job.pause_flag.is_set():
                            job.state = "paused"; job.speed = 0
                            events.put(("say", "⏸ Paused.")); return
                        data = futs.popleft().result()
                        fh.write(data)
                        pos += len(data); job.received = pos; t_bytes += len(data)
                        job.speed = t_bytes / max(time.time() - t0, 0.001)
                        submit()
                        events.put(("progress", (job, pos / total if total else 1.0)))
                finally:
                    ex.shutdown(wait=False, cancel_futures=True)

            # finalize
            if job.save_to_vault:
                vault.commit_file(tmp, name)   # encrypt → vault container
                try: tmp.unlink()
                except Exception: pass
            else:
                os.replace(tmp, name)
            job.state, job.speed = "done", 0
            events.put(("progress", (job, 1.0)))
            events.put(("say", f"✔ Done: {name}"))
            events.put(("vault", None))
        except Exception as e:
            job.state, job.error, job.speed = "failed", str(e)[:160], 0
            events.put(("say", f"❌ Failed: {job.error}"))

    def _get_range(self, url: str, a: int, b: int) -> bytes:
        last: Exception | None = None
        for attempt in range(MAX_RETRY):
            try:
                r = self.session.get(f"{url}/{a}-{b}", timeout=30,
                                     proxies=self.pool.requests_proxies,
                                     verify=self.verify_tls)
                r.raise_for_status()
                if len(r.content) != b - a + 1:
                    raise IOError(f"short read {len(r.content)}/{b - a + 1}")
                return r.content
            except Exception as e:
                last = e
                self.pool.mark_current_failed()
                time.sleep(min(2 ** attempt, 6))
        raise RuntimeError(f"chunk {a}-{b} fail: {last}")

    @staticmethod
    def _clean_name(n: str, fid: str) -> str:
        n = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", n).strip().strip(".") or f"mega_{fid}"
        return n[:120]
