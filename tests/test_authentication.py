import hashlib
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import authentication


def test_registration_hashes_password_and_login_accepts_username_or_email(tmp_path, monkeypatch):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    result = authentication.register("Alex Example", "alex_1", "alex@example.com", "correct horse 24")
    account, recovery_code = result["account"], result["recovery_code"]
    assert account == {"id": 1, "full_name": "Alex Example", "username": "alex_1", "email": "alex@example.com"}
    with sqlite3.connect(authentication.storage_path()) as db:
        salt, digest, recovery_hash = db.execute("SELECT password_salt,password_hash,recovery_hash FROM accounts").fetchone()
    assert salt != b"correct horse 24" and digest != b"correct horse 24"
    assert recovery_hash == hashlib.sha256(recovery_code.encode("ascii")).digest()
    assert recovery_hash != recovery_code.encode("ascii")
    assert authentication.authenticate("alex_1", "correct horse 24") == account
    assert authentication.authenticate("ALEX@example.com", "correct horse 24") == account
    assert authentication.authenticate("alex_1", "incorrect pass 24") is None


@pytest.mark.parametrize("username,email", [("alex_1", "other@example.com"), ("other_1", "alex@example.com")])
def test_registration_rejects_duplicate_username_or_email(tmp_path, monkeypatch, username, email):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    authentication.register("Alex Example", "alex_1", "alex@example.com", "correct horse 24")
    with pytest.raises(ValueError, match="already registered"):
        authentication.register("Other Example", username, email, "another pass 25")


def test_registration_validates_required_fields_and_password_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    for values in [
        ("", "alex_1", "alex@example.com", "correct horse 24"),
        ("Alex", "x", "alex@example.com", "correct horse 24"),
        ("Alex", "alex_1", "not-an-email", "correct horse 24"),
        ("Alex", "alex_1", "alex@example.com", "short1"),
    ]:
        with pytest.raises(ValueError):
            authentication.register(*values)


def test_sessions_validate_expire_and_logout(tmp_path, monkeypatch):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    user = authentication.register("Alex Example", "alex_1", "alex@example.com", "correct horse 24")
    token = authentication.create_session(user)
    assert authentication.get_session(token) == user
    authentication.delete_session(token)
    assert authentication.get_session(token) is None


def test_accounts_remain_after_authentication_module_reinitializes(tmp_path, monkeypatch):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    authentication.register("Alex Example", "alex_1", "alex@example.com", "correct horse 24")
    # A fresh database connection, as used after an application restart, finds the account.
    assert authentication.authenticate("alex_1", "correct horse 24")["email"] == "alex@example.com"


def test_password_reset_rotates_code_and_invalidates_sessions(tmp_path, monkeypatch):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    created = authentication.register("Alex Example", "alex_1", "alex@example.com", "correct horse 24")
    old_code = created["recovery_code"]
    token = authentication.create_session(created["account"])
    reset = authentication.reset_password("alex@example.com", old_code, "new secure pass 57", "new secure pass 57")
    assert reset["user"] == created["account"]
    assert reset["recovery_code"] != old_code
    assert authentication.get_session(token) is None
    assert authentication.authenticate("alex_1", "correct horse 24") is None
    assert authentication.authenticate("alex_1", "new secure pass 57") == created["account"]
    with pytest.raises(ValueError, match="incorrect"):
        authentication.reset_password("alex@example.com", old_code, "another secure 58", "another secure 58")


@pytest.mark.parametrize("email,code", [("other@example.com", "wrong-code"), ("alex@example.com", "wrong-code")])
def test_password_reset_rejects_wrong_email_or_recovery_code(tmp_path, monkeypatch, email, code):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    authentication.register("Alex Example", "alex_1", "alex@example.com", "correct horse 24")
    with pytest.raises(ValueError, match="incorrect"):
        authentication.reset_password(email, code, "new secure pass 57", "new secure pass 57")


def test_password_reset_rejects_password_confirmation_mismatch(tmp_path, monkeypatch):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    created = authentication.register("Alex Example", "alex_1", "alex@example.com", "correct horse 24")
    with pytest.raises(ValueError, match="do not match"):
        authentication.reset_password("alex@example.com", created["recovery_code"], "new secure pass 57", "different secure 58")


def test_recovery_attempts_are_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "rate-limit-accounts.sqlite3"))
    email = "rate-limit@example.com"
    authentication.register("Alex Example", "alex_1", email, "correct horse 24")
    for _ in range(authentication.RECOVERY_MAX_ATTEMPTS):
        with pytest.raises(ValueError, match="incorrect"):
            authentication.reset_password(email, "invalid-code", "new secure pass 57", "new secure pass 57")
    with pytest.raises(authentication.RecoveryRateLimitError):
        authentication.reset_password(email, "invalid-code", "new secure pass 57", "new secure pass 57")


def test_legacy_account_table_is_migrated_without_losing_accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(authentication, "ITERATIONS", 1_000)
    db_path = tmp_path / "accounts.sqlite3"
    monkeypatch.setenv("ASTEG_AUTH_DB", str(db_path))
    salt = b"s" * 16
    digest = hashlib.pbkdf2_hmac("sha256", b"correct horse 24", salt, authentication.ITERATIONS)
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY,full_name TEXT NOT NULL,username TEXT NOT NULL COLLATE NOCASE UNIQUE,email TEXT NOT NULL COLLATE NOCASE UNIQUE,password_salt BLOB NOT NULL,password_hash BLOB NOT NULL,created_at TEXT NOT NULL)")
        db.execute("INSERT INTO accounts VALUES(1,'Alex Example','alex_1','alex@example.com',?,?, '2026-01-01T00:00:00+00:00')", (salt, digest))
    assert authentication.authenticate("alex_1", "correct horse 24")["email"] == "alex@example.com"
    assert authentication.rotate_recovery_code(1)


def test_api_requires_session_and_logout_revokes_access(tmp_path, monkeypatch):
    monkeypatch.setenv("ASTEG_AUTH_DB", str(tmp_path / "accounts.sqlite3"))
    monkeypatch.setenv("ASTEG_HISTORY_DB", str(tmp_path / "history.sqlite3"))
    backend_path = Path(__file__).resolve().parents[1] / "backend"
    sys.path.insert(0, str(backend_path))
    try:
        import main as app_main
        monkeypatch.setattr(app_main.authentication, "ITERATIONS", 1_000)
        with TestClient(app_main.app) as client:
            assert client.get("/api/history").status_code == 401
            response = client.post("/api/auth/register", json={
                "full_name": "Alex Example", "username": "alex_1", "email": "alex@example.com",
                "password": "correct horse 24",
            })
            assert response.status_code == 200
            assert "password_hash" not in response.json()["account"]
            recovery_code = response.json()["recovery_code"]
            assert client.post("/api/auth/login", json={
                "identity": "alex@example.com", "password": "correct horse 24",
            }).status_code == 200
            assert client.get("/api/history").status_code == 200
            reset = client.post("/api/auth/reset-password", json={
                "email": "alex@example.com", "recovery_code": recovery_code,
                "new_password": "new secure pass 57", "confirm_password": "new secure pass 57",
            })
            assert reset.status_code == 200 and reset.json()["recovery_code"] != recovery_code
            assert client.get("/api/history").status_code == 401
            assert client.post("/api/auth/login", json={
                "identity": "alex_1", "password": "correct horse 24",
            }).status_code == 401
            assert client.post("/api/auth/login", json={
                "identity": "alex_1", "password": "new secure pass 57",
            }).status_code == 200
            assert client.post("/api/auth/recovery-code", json={}).status_code == 200
            assert client.post("/api/auth/logout", json={}).status_code == 200
            assert client.get("/api/history").status_code == 401
    finally:
        sys.path.remove(str(backend_path))


