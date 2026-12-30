"""Local account and short lived session storage for the desktop application."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time

ITERATIONS = 600_000
SESSION_SECONDS = 12 * 60 * 60
RECOVERY_WINDOW_SECONDS = 15 * 60
RECOVERY_MAX_ATTEMPTS = 5
COOKIE_NAME = "asteg_session"
_sessions: dict[str, tuple[dict, datetime]] = {}
_recovery_attempts: dict[str, list[float]] = {}
_lock = threading.RLock()


class RecoveryRateLimitError(ValueError):
    pass


def storage_path() -> Path:
    override = os.environ.get("ASTEG_AUTH_DB")
    root = Path(override).expanduser().parent if override else Path(
        os.environ.get("LOCALAPPDATA", Path.home())
    ) / "AudioSteganography"
    root.mkdir(parents=True, exist_ok=True)
    return Path(override).expanduser() if override else root / "accounts.sqlite3"


def _connect() -> sqlite3.Connection:
    db = sqlite3.connect(storage_path(), timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("""CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY,
        full_name TEXT NOT NULL,
        username TEXT NOT NULL COLLATE NOCASE UNIQUE,
        email TEXT NOT NULL COLLATE NOCASE UNIQUE,
        password_salt BLOB NOT NULL,
        password_hash BLOB NOT NULL,
        recovery_hash BLOB,
        recovery_created_at TEXT,
        created_at TEXT NOT NULL
    )""")
    columns = {row["name"] for row in db.execute("PRAGMA table_info(accounts)")}
    if "recovery_hash" not in columns:
        db.execute("ALTER TABLE accounts ADD COLUMN recovery_hash BLOB")
    if "recovery_created_at" not in columns:
        db.execute("ALTER TABLE accounts ADD COLUMN recovery_created_at TEXT")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_recovery_hash "
               "ON accounts(recovery_hash) WHERE recovery_hash IS NOT NULL")
    return db


def validate_registration(full_name: str, username: str, email: str, password: str) -> str | None:
    if not full_name.strip() or len(full_name.strip()) > 120:
        return "Enter your name (up to 120 characters)."
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        return "Username must be 3–32 characters using letters, numbers, dots, underscores, or hyphens."
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        return "Enter a valid email address."
    if len(password) < 10 or len(password) > 256 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        return "Password must be 10–256 characters and include a letter and a number."
    return None


def _new_recovery_code() -> tuple[str, bytes]:
    code = secrets.token_urlsafe(24)
    return code, hashlib.sha256(code.encode("ascii")).digest()


def register(full_name: str, username: str, email: str, password: str) -> dict:
    message = validate_registration(full_name, username, email, password)
    if message:
        raise ValueError(message)
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    for _ in range(5):
        recovery_code, recovery_hash = _new_recovery_code()
        try:
            with _connect() as db:
                db.execute("INSERT INTO accounts(full_name,username,email,password_salt,password_hash,recovery_hash,recovery_created_at,created_at) VALUES(?,?,?,?,?,?,?,?)",
                           (full_name.strip(), username.strip(), email.strip().lower(), salt, digest, recovery_hash,
                            datetime.now(timezone.utc).isoformat(timespec="seconds"),
                            datetime.now(timezone.utc).isoformat(timespec="seconds")))
                row = db.execute("SELECT id,full_name,username,email FROM accounts WHERE username=?", (username.strip(),)).fetchone()
            return {"account": dict(row), "recovery_code": recovery_code}
        except sqlite3.IntegrityError as exc:
            if "recovery_hash" in str(exc).lower():
                continue
            raise ValueError("That username or email address is already registered.") from exc
    raise RuntimeError("Could not generate a unique recovery code. Please try again.")


def authenticate(identity: str, password: str) -> dict | None:
    with _connect() as db:
        row = db.execute("SELECT id,full_name,username,email,password_salt,password_hash FROM accounts WHERE username=? OR email=?",
                         (identity.strip(), identity.strip())).fetchone()
    if row is None:
        return None
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), row["password_salt"], ITERATIONS)
    if not hmac.compare_digest(digest, row["password_hash"]):
        return None
    return {key: row[key] for key in ("id", "full_name", "username", "email")}


def create_session(user: dict) -> str:
    token = secrets.token_urlsafe(32)
    with _lock:
        _sessions[token] = (dict(user), datetime.now(timezone.utc) + timedelta(seconds=SESSION_SECONDS))
    return token


def get_session(token: str | None) -> dict | None:
    if not token:
        return None
    with _lock:
        entry = _sessions.get(token)
        if not entry:
            return None
        user, expires = entry
        if expires <= datetime.now(timezone.utc):
            _sessions.pop(token, None)
            return None
        return dict(user)


def delete_session(token: str | None) -> None:
    if token:
        with _lock:
            _sessions.pop(token, None)


def _validate_new_password(password: str, confirm_password: str) -> str | None:
    if password != confirm_password:
        return "The new passwords do not match."
    if len(password) < 10 or len(password) > 256 or not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        return "Password must be 10–256 characters and include a letter and a number."
    return None


def _recovery_rate_key(email: str) -> str:
    return hashlib.sha256(email.strip().casefold().encode("utf-8")).hexdigest()


def _check_recovery_rate(email: str, *, failed: bool = False) -> None:
    now = time.monotonic()
    key = _recovery_rate_key(email)
    with _lock:
        attempts = [stamp for stamp in _recovery_attempts.get(key, []) if now - stamp < RECOVERY_WINDOW_SECONDS]
        _recovery_attempts[key] = attempts
        if len(attempts) >= RECOVERY_MAX_ATTEMPTS:
            raise RecoveryRateLimitError("Too many recovery attempts. Wait 15 minutes and try again.")
        if failed:
            attempts.append(now)


def _invalidate_user_sessions(user_id: int) -> None:
    with _lock:
        for token, (user, _) in list(_sessions.items()):
            if user.get("id") == user_id:
                _sessions.pop(token, None)


def _store_recovery_code(user_id: int) -> str:
    for _ in range(5):
        code, digest = _new_recovery_code()
        try:
            with _connect() as db:
                changed = db.execute("UPDATE accounts SET recovery_hash=?, recovery_created_at=? WHERE id=?",
                                     (digest, datetime.now(timezone.utc).isoformat(timespec="seconds"), user_id)).rowcount
                if not changed:
                    raise ValueError("Account is not available.")
            return code
        except sqlite3.IntegrityError as exc:
            if "recovery_hash" in str(exc).lower():
                continue
            raise
    raise RuntimeError("Could not generate a unique recovery code. Please try again.")


def rotate_recovery_code(user_id: int) -> str:
    return _store_recovery_code(user_id)


def reset_password(email: str, recovery_code: str, new_password: str, confirm_password: str) -> dict:
    message = _validate_new_password(new_password, confirm_password)
    if message:
        raise ValueError(message)
    normalized_email = email.strip().lower()
    if len(normalized_email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", normalized_email):
        raise ValueError("Enter a valid email address.")
    if not recovery_code or len(recovery_code) > 128:
        _check_recovery_rate(normalized_email, failed=True)
        raise ValueError("Email address or recovery code is incorrect.")
    _check_recovery_rate(normalized_email)
    supplied_hash = hashlib.sha256(recovery_code.encode("utf-8")).digest()
    with _connect() as db:
        row = db.execute("SELECT id,full_name,username,email,recovery_hash FROM accounts WHERE email=?",
                         (normalized_email,)).fetchone()
    stored_hash = row["recovery_hash"] if row and row["recovery_hash"] is not None else bytes(32)
    valid = hmac.compare_digest(supplied_hash, stored_hash) and row is not None and row["recovery_hash"] is not None
    if not valid:
        _check_recovery_rate(normalized_email, failed=True)
        raise ValueError("Email address or recovery code is incorrect.")

    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", new_password.encode("utf-8"), salt, ITERATIONS)
    user = {key: row[key] for key in ("id", "full_name", "username", "email")}
    for _ in range(5):
        new_recovery_code, new_recovery_hash = _new_recovery_code()
        try:
            with _connect() as db:
                changed = db.execute("UPDATE accounts SET password_salt=?,password_hash=?,recovery_hash=?,recovery_created_at=? "
                                     "WHERE id=? AND recovery_hash=?",
                                     (salt, digest, new_recovery_hash, datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                      row["id"], row["recovery_hash"])).rowcount
                if not changed:
                    _check_recovery_rate(normalized_email, failed=True)
                    raise ValueError("Email address or recovery code is incorrect.")
            break
        except sqlite3.IntegrityError as exc:
            if "recovery_hash" in str(exc).lower():
                continue
            raise
    else:
        raise RuntimeError("Could not generate a unique recovery code. Please try again.")
    _invalidate_user_sessions(row["id"])
    with _lock:
        _recovery_attempts.pop(_recovery_rate_key(normalized_email), None)
    return {"user": user, "recovery_code": new_recovery_code}

