"""
vault_manager.py — Encrypted Vault (software ka apna storage).
• Har file AES-256-GCM me encrypt hokar vault/ container me rehti hai.
• C: par sirf aik vault file — Windows usay 1 file samajhta hai.
• Quota default 2048 GB (virtual) — real limit = jahan vault file rakho.
• Export = decrypt karke bahar copy. Quota bar bar check hota hai.
"""
from __future__ import annotations
import os, json, secrets
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from security import SecureConfig

QUOTA_GB_DEFAULT = 2048
INDEX = "vault.index.json"


class VaultManager:
    def __init__(self, cfg: SecureConfig, root: Path) -> None:
        self.cfg = cfg
        self.root = Path(root)
        self.files_dir = self.root / "objects"
        self.tmp_dir = self.root / "tmp"
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self._key = cfg.vault_key()          # 32-byte, OS keyring + KDF
        self._index = self._load_index()

    # ---------- index ----------
    def _load_index(self) -> dict:
        p = self.root / INDEX
        if p.exists():
            try: return json.loads(p.read_text(encoding="utf-8"))
            except Exception: return {}
        return {}

    def _save_index(self) -> None:
        (self.root / INDEX).write_text(json.dumps(self._index, indent=2), encoding="utf-8")

    # ---------- crypto ----------
    def _seal(self, data: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + AESGCM(self._key).encrypt(nonce, data, None)

    def _open(self, blob: bytes) -> bytes:
        return AESGCM(self._key).decrypt(blob[:12], blob[12:], None)

    # ---------- api used by app.py ----------
    def tmp_path(self, name: str) -> Path:
        safe = "".join(c if c.isalnum() or c in "._- " else "_" for c in name)[:100]
        return self.tmp_dir / (safe + ".part")

    def commit_file(self, tmp: Path, name: str) -> str:
        """Download complete → encrypt karke vault me seal karo, tmp delete."""
        oid = secrets.token_hex(8)
        data = Path(tmp).read_bytes()
        if not self.has_room(len(data)):
            raise RuntimeError("Vault quota full — purani files delete/export karein.")
        (self.files_dir / (oid + ".bin")).write_bytes(self._seal(data))
        self._index[oid] = {"name": name, "size": len(data),
                            "at": datetime.now().isoformat(timespec="seconds")}
        self._save_index()
        try: Path(tmp).unlink()
        except Exception: pass
        return oid

    def list_files(self) -> list[dict]:
        out = []
        for oid, m in self._index.items():
            out.append({"id": oid, "name": m["name"],
                        "size_mb": m["size"] / 1e6, "at": m.get("at", "")})
        return sorted(out, key=lambda x: x["at"], reverse=True)

    def export_file(self, name: str, dest_dir: Path) -> Path:
        for oid, m in self._index.items():
            if m["name"] == name:
                blob = (self.files_dir / (oid + ".bin")).read_bytes()
                dest = Path(dest_dir) / name
                dest.write_bytes(self._open(blob))
                return dest
        raise FileNotFoundError(name)

    def delete_file(self, oid: str) -> None:
        if oid in self._index:
            try: (self.files_dir / (oid + ".bin")).unlink()
            except Exception: pass
            del self._index[oid]; self._save_index()

    def used_bytes(self) -> int:
        return sum(m["size"] for m in self._index.values())

    def has_room(self, n: int) -> bool:
        quota = int(self.cfg.get("vault_quota_gb", QUOTA_GB_DEFAULT)) * 1_000_000_000
        return self.used_bytes() + n <= quota

    def info(self) -> dict:
        return {"used_gb": self.used_bytes() / 1e9,
                "quota_gb": int(self.cfg.get("vault_quota_gb", QUOTA_GB_DEFAULT)),
                "files": len(self._index),
                "encrypted": "AES-256-GCM",
                "on_c_drive": "0 bytes extra (vault container ke andar)"}
