"""Configuration & credential management for v2-scaner."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path(os.environ.get("V2SCANER_CONFIG", "/etc/v2-scaner/config.json"))


def hash_password(password: str, salt: str | None = None) -> str:
    s = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), s.encode("utf-8"), 120_000).hex()
    return f"pbkdf2${s}${dk}"


def verify_password(password: str, stored: str) -> bool:
    if not stored or "$" not in stored:
        return False
    parts = stored.split("$")
    if len(parts) != 3 or parts[0] != "pbkdf2":
        return False
    expected = hash_password(password, parts[1])
    return hmac.compare_digest(expected, stored)


@dataclass
class ScannerConfig:
    host: str = "0.0.0.0"
    port: int = 8448
    username: str = "admin"
    password_hash: str = ""
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32))

    # SSL
    ssl_enabled: bool = False
    ssl_domain: str = ""
    ssl_cert: str = ""
    ssl_key: str = ""

    # VPN Panel connection
    panel_type: str = "auto"  # auto | xui | nova | marzban | pasarguard | hmpanel
    panel_url: str = ""
    panel_user: str = ""
    panel_pass: str = ""
    panel_token: str = ""
    panel_verify_ssl: bool = False

    # Log collector
    access_log_path: str = ""
    docker_container: str = ""
    retention_days: int = 14
    online_window_seconds: int = 120

    # Telegram Alerts
    tg_bot_token: str = ""
    tg_chat_id: str = ""

    # Database
    db_path: str = "/var/lib/v2-scaner/scanner.db"

    @classmethod
    def load(cls, path: Path | None = None) -> "ScannerConfig":
        target = path or DEFAULT_CONFIG_PATH
        if not target.is_file():
            cfg = cls()
            if not cfg.password_hash:
                cfg.password_hash = hash_password("admin")
            return cfg
        data = json.loads(target.read_text(encoding="utf-8"))
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        cfg = cls(**filtered)
        if not cfg.password_hash:
            cfg.password_hash = hash_password("admin")
        if not cfg.secret_key:
            cfg.secret_key = secrets.token_hex(32)
        return cfg

    def save(self, path: Path | None = None) -> None:
        target = path or DEFAULT_CONFIG_PATH
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(asdict(self), ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass

    def sign_session(self, username: str) -> str:
        sig = hmac.new(self.secret_key.encode("utf-8"), username.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{username}:{sig}"

    def verify_session(self, token: str | None) -> str | None:
        if not token or ":" not in token:
            return None
        user, sig = token.rsplit(":", 1)
        expected = hmac.new(self.secret_key.encode("utf-8"), user.encode("utf-8"), hashlib.sha256).hexdigest()
        return user if hmac.compare_digest(sig, expected) and user == self.username else None
