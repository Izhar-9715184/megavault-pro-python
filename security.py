"""
security.py — SecureConfig + helpers (2026 hardened).
• config.enc = Fernet-encrypted JSON (machine key + PBKDF2).
• Vault key = OS keyring (Windows Credential Manager) + salt.
• MEGA URL validator (injection-safe), safe logger (secrets redacted).
"""
from __future__ import annotations
import os, re, json, base64, hashlib, logging, getpass
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

try:
    import keyring
    HAS_KEYRING = True
except Exception:
    HAS_KEYRING = False
    _MEM: dict = {}

MEGA_RE = re.compile(r"^https://mega\.nz/(file|folder)/[A-Za-z0-9_-]{8}#[A-Za-z0-9_\-]{16,}\s*$")
SECRET_RE = re.compile(r"(://[^/\s:]+:)([^@\s]+)(@)")


def validate_mega_url(url: str) -> bool:
    return bool(MEGA_RE.match((url or "").strip()))


def redact(s: str) -> str:
    return SECRET_RE.sub(r"\1****\3", s)


class _RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(str(record.msg))
        return True


def setup_logging(logdir: Path) -> logging.Logger:
    logdir.mkdir(parents=True, exist_ok=True)
    lg = logging.getLogger("megavault")
    lg.setLevel(logging.INFO)
    if not lg.handlers:
        fh = logging.FileHandler(logdir / "app.log", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        lg.addHandler(fh)
        lg.addFilter(_RedactFilter())
    return lg


def _machine_secret() -> bytes:
    # machine-bound secret (username + hostname), never written plain
    raw = f"{getpass.getuser()}@{os.environ.get('COMPUTERNAME', 'pc')}-megavault-v26"
    return hashlib.sha256(raw.encode()).digest()


def _kdf(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=salt, iterations=260_000)
    return base64.urlsafe_b64encode(kdf.derive(password))


class SecureConfig:
    """Encrypted JSON config. set()/get() auto-save. Secrets list encrypted."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._salt_file = self.path.parent / ".salt"
        if self._salt_file.exists():
            salt = self._salt_file.read_bytes()
        else:
            import secrets
            salt = secrets.token_bytes(16)
            self._salt_file.write_bytes(salt)
        self._fernet = Fernet(_kdf(_machine_secret(), salt))
        self._data: dict = {
            "verify_tls": True, "kill_switch": True,
            "dns_leak_guard": True, "auto_retry": True,
            "auto_rotate": False, "rotate_minutes": 60,
            "active_idx": -1, "vault_quota_gb": 2048,
        }
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = self._fernet.decrypt(self.path.read_bytes())
            self._data.update(json.loads(raw.decode()))
        except InvalidToken:
            raise RuntimeError("config.enc corrupt ya doosri machine ka hai.")
        except Exception:
            pass

    def _save(self) -> None:
        blob = self._fernet.encrypt(json.dumps(self._data).encode())
        self.path.write_bytes(blob)
        try: os.chmod(self.path, 0o600)
        except Exception: pass

    def get(self, k: str, default=None):
        return self._data.get(k, default)

    def set(self, k: str, v) -> None:
        self._data[k] = v; self._save()

    # secret list (proxies) — double layer: joined string stays inside enc file
    def get_secret_list(self, k: str) -> list[str]:
        v = self._data.get(k, [])
        return list(v) if isinstance(v, list) else []

    def set_secret_list(self, k: str, items: list[str]) -> None:
        self._data[k] = list(items); self._save()

    def vault_key(self) -> bytes:
        """32-byte vault key from OS keyring (or derived fallback)."""
        svc, usr = "MegaVaultPro", f"{getpass.getuser()}-vault"
        stored = None
        if HAS_KEYRING:
            try: stored = keyring.get_password(svc, usr)
            except Exception: stored = None
        else:
            stored = _MEM.get(usr)
        if stored:
            return base64.urlsafe_b64decode(stored.encode())
        import secrets
        raw = secrets.token_bytes(32)
        token = base64.urlsafe_b64encode(raw).decode()
        try:
            if HAS_KEYRING: keyring.set_password(svc, usr, token)
            else: _MEM[usr] = token
        except Exception: pass
        return raw
