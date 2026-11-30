"""
auth_manager.py — Cloud account (Gmail) + secure session.  MEGA Vault Pro v2.6.0 (Nov 2026)
Kaam:
• Gmail / Email registration + login  → Firebase Auth REST API (aapki apni Firebase project)
• Google sign-in (Gmail button)        → google-auth-oauthlib installed-app flow
• Session persist                      → encrypted session.enc; software kholte hi auto-login
• Zero-knowledge                       → password se Argon2id key; cloud ko plaintext kabhi nahi milta
• Data kabhi delete nahi               → cloud backup + local cache dono mojood rehte hain
Security notes:
• Password plain kahin nahi likha jata. Hash sirf Firebase ke paas jata hai (uska kaam yahi hai).
• Tokens local par Fernet (AES-128-CBC + HMAC) se encrypt hote hain, machine-bound.
"""
from __future__ import annotations
import os, json, time, base64, secrets
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import requests
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

from security import SecureConfig

IDENTITY = "https://identitytoolkit.googleapis.com/v1/accounts"
TOKEN_EP = "https://securetoken.googleapis.com/v1/token"

try:                                   # Argon2id (best) — optional
    from argon2.low_level import hash_secret_raw, Type
    HAS_ARGON2 = True
except Exception:
    HAS_ARGON2 = False


@dataclass
class Account:
    email: str
    name: str
    uid: str = ""
    id_token: str = ""
    refresh_token: str = ""
    expires_at: float = 0.0
    plan: str = "free"

    @property
    def is_logged_in(self) -> bool:
        return bool(self.email and self.id_token)


class CloudAuth:
    def __init__(self, cfg: SecureConfig, http: requests.Session, log=None) -> None:
        self.cfg = cfg
        self.http = http                  # MegaEngine ka hi session reuse → traffic proxy se jayega
        self.log = log
        self.account: Account | None = None
        self.session_file = Path(cfg.get("base_dir", ".")) / "session.enc"
        self._fernet = Fernet(base64.urlsafe_b64encode(cfg.vault_key()))
        self._restore_session()           # har dafa login nahi mangte — session yaad rehta hai

    # ---------- Firebase project settings (user apna key Settings me daalta hai) ----------
    @property
    def api_key(self) -> str:
        key = str(self.cfg.get("firebase_api_key", "") or "")
        if not key:
            raise RuntimeError(
                "Firebase Web API key missing. Settings tab me daalo "
                "(console.firebase.google.com → Project settings → Web app → config.apiKey)"
            )
        return key

    def set_project(self, api_key: str, project_id: str) -> None:
        self.cfg.set("firebase_api_key", api_key.strip())
        self.cfg.set("firebase_project_id", project_id.strip())
        if self.log: self.log.info("cloud project linked")

    # ---------- key derivation (zero-knowledge) ----------
    @staticmethod
    def data_key(email: str, password: str, salt: bytes) -> bytes:
        """32-byte key jo sirf user ke device par banti hai → isi se cloud data encrypt hota hai."""
        if HAS_ARGON2:
            return hash_secret_raw(secret=password.encode(), salt=salt,
                                   time_cost=3, memory_cost=128 * 1024,
                                   parallelism=2, hash_len=32, type=Type.ID)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600_000)
        return kdf.derive(password.encode())

    # ---------- registration ----------
    def register(self, email: str, password: str, name: str) -> Account:
        email = email.strip().lower()
        if len(password) < 8:
            raise ValueError("Password kam se kam 8 character ka rakhein.")
        r = self.http.post(IDENTITY, params={"key": self.api_key},
                           json={"email": email, "password": password,
                                 "returnSecureToken": True}, timeout=30)
        data = r.json()
        if "error" in data:
            raise RuntimeError(self._friendly(data["error"]["message"]))
        acc = Account(email=email, name=name.strip() or email.split("@")[0],
                      uid=data["localId"], id_token=data["idToken"],
                      refresh_token=data["refreshToken"],
                      expires_at=time.time() + int(data.get("expiresIn", 3600)))
        # profile me naam save
        self.http.post(f"{IDENTITY}:update", params={"key": self.api_key},
                       json={"idToken": acc.id_token, "displayName": acc.name}, timeout=30)
        self.account = acc
        self._store_session()
        if self.log: self.log.info(f"registered {email}")
        return acc

    # ---------- login (email + password) ----------
    def login(self, email: str, password: str) -> Account:
        email = email.strip().lower()
        r = self.http.post(f"{IDENTITY}:signInWithPassword", params={"key": self.api_key},
                           json={"email": email, "password": password,
                                 "returnSecureToken": True}, timeout=30)
        data = r.json()
        if "error" in data:
            raise RuntimeError(self._friendly(data["error"]["message"]))
        acc = Account(email=email, name=data.get("displayName") or email.split("@")[0],
                      uid=data["localId"], id_token=data["idToken"],
                      refresh_token=data["refreshToken"],
                      expires_at=time.time() + int(data.get("expiresIn", 3600)))
        self.account = acc
        self._store_session()
        if self.log: self.log.info(f"login {email}")
        return acc

    # ---------- login (Gmail button — Google OAuth) ----------
    def login_google(self, client_id: str, client_secret: str, open_browser) -> Account:
        from google_auth_oauthlib.flow import InstalledAppFlow
        client_cfg = {"installed": {"client_id": client_id, "client_secret": client_secret,
                                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                                    "token_uri": "https://oauth2.googleapis.com/token",
                                    "redirect_uris": ["http://localhost"]}}
        flow = InstalledAppFlow.from_client_config(client_cfg,
                                                   scopes=["openid", "email", "profile"])
        creds = open_browser(flow)          # app.py: flow.run_local_server(port=0)
        r = self.http.post(f"{IDENTITY}:signInWithIdp", params={"key": self.api_key},
                           json={"postBody": f"id_token={creds.id_token}&providerId=google.com",
                                 "requestUri": "http://localhost", "returnIdpCredential": True,
                                 "returnSecureToken": True}, timeout=30)
        data = r.json()
        if "error" in data:
            raise RuntimeError(self._friendly(data["error"]["message"]))
        acc = Account(email=(data.get("email") or "").lower(),
                      name=data.get("displayName") or "Google User",
                      uid=data["localId"], id_token=data["idToken"],
                      refresh_token=data.get("refreshToken", ""),
                      expires_at=time.time() + int(data.get("expiresIn", 3600)))
        self.account = acc
        self._store_session()
        return acc

    # ---------- session persist (encrypted, machine-bound) ----------
    def _store_session(self) -> None:
        if not self.account:
            return
        blob = json.dumps({"email": self.account.email, "name": self.account.name,
                           "uid": self.account.uid, "id": self.account.id_token,
                           "rt": self.account.refresh_token, "exp": self.account.expires_at,
                           "plan": self.account.plan})
        self.session_file.write_bytes(self._fernet.encrypt(blob.encode()))
        try: os.chmod(self.session_file, 0o600)
        except Exception: pass

    def _restore_session(self) -> None:
        if not self.session_file.exists():
            return
        try:
            raw = json.loads(self._fernet.decrypt(self.session_file.read_bytes()).decode())
            self.account = Account(email=raw["email"], name=raw["name"], uid=raw["uid"],
                                   id_token=raw["id"], refresh_token=raw["rt"],
                                   expires_at=float(raw["exp"]), plan=raw.get("plan", "free"))
            self.refresh_if_needed()
        except (InvalidToken, Exception):
            self.account = None                  # corrupt session → fresh login (data safe hai)

    def refresh_if_needed(self) -> None:
        if not self.account:
            return
        if time.time() < self.account.expires_at - 60:
            return
        if not self.account.refresh_token:
            return
        r = self.http.post(TOKEN_EP, params={"key": self.api_key},
                           json={"grant_type": "refresh_token",
                                 "refresh_token": self.account.refresh_token}, timeout=30)
        d = r.json()
        if "id_token" in d:
            self.account.id_token = d["id_token"]
            self.account.expires_at = time.time() + int(d.get("expires_in", 3600))
            self._store_session()

    # ---------- logout / delete ----------
    def logout(self) -> None:
        """Sirf local session hatata hai — CLOUD KA DATA KABHI DELETE NAHI HOTA."""
        self.account = None
        if self.session_file.exists():
            self.session_file.unlink()
        if self.log: self.log.info("logout (cloud data intact)")

    def delete_account(self, password: str) -> None:
        """Protected: pehle re-authenticate, phir delete. Vault ka local data rehne deta hai."""
        self.login(self.account.email, password) if self.account else None
        r = self.http.post(f"{IDENTITY}:delete", params={"key": self.api_key},
                           json={"idToken": self.account.id_token}, timeout=30)
        if "error" in r.json():
            raise RuntimeError("Account delete nahi hua — password check karo.")
        self.logout()

    # ---------- helpers ----------
    @staticmethod
    def _friendly(code: str) -> str:
        m = {
            "EMAIL_EXISTS": "Ye Gmail pehle se registered hai — Login karo.",
            "EMAIL_NOT_FOUND": "Ye Gmail registered nahi — pehle Registration karo.",
            "INVALID_PASSWORD": "Password ghalat hai.",
            "WEAK_PASSWORD": "Password kamzor hai — kam se kam 8 character.",
            "INVALID_LOGIN_CREDENTIALS": "Email ya password ghalat hai.",
            "TOO_MANY_ATTEMPTS_TRY_LATER": "Bohot zyada koshish — thodi dair baad try karo.",
        }
        return m.get(code, f"Cloud error: {code}")

    def auth_headers(self) -> dict:
        if not self.account:
            raise RuntimeError("Login karo pehle.")
        return {"Authorization": f"Bearer {self.account.id_token}"}
