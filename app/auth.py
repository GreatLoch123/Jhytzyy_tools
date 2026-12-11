from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from http.cookies import CookieError, SimpleCookie
from typing import Any

from .db import connect


MODULES = ("topology", "navs", "locate", "remote", "settings")
SESSION_COOKIE = "netops_session"
SESSION_TTL_SECONDS = 30 * 24 * 60 * 60
PASSWORD_ITERATIONS = 310_000


def _public_account(row: Any) -> dict[str, Any]:
    is_admin = bool(row["is_admin"])
    try:
        permissions = json.loads(row["permissions"] or "[]")
    except (TypeError, json.JSONDecodeError):
        permissions = []
    if is_admin:
        permissions = list(MODULES)
    return {
        "id": row["id"],
        "username": row["username"],
        "is_admin": is_admin,
        "enabled": bool(row["enabled"]),
        "permissions": [module for module in permissions if module in MODULES],
        "created_at": row["created_at"],
    }


def setup_required() -> bool:
    with connect() as conn:
        return conn.execute("SELECT 1 FROM user_accounts LIMIT 1").fetchone() is None


def _validate_credentials(username: str, password: str, require_password: bool = True) -> tuple[str, str]:
    username = str(username or "").strip()
    password = str(password or "")
    if not 2 <= len(username) <= 64 or re.search(r"[\x00-\x1f\x7f]", username):
        raise ValueError("账号长度需为 2 到 64 个字符")
    if require_password and not password:
        raise ValueError("密码不能为空")
    if len(password) > 256:
        raise ValueError("密码不能超过 256 个字符")
    return username, password


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt.hex()}${digest.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt_hex, expected_hex = stored.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds)
        ).hex()
        return hmac.compare_digest(actual, expected_hex)
    except (ValueError, TypeError):
        return False


def _new_session(user_id: int) -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    now = int(time.time())
    with connect() as conn:
        conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (now,))
        conn.execute(
            "INSERT INTO auth_sessions (token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, ?)",
            (token_hash, user_id, csrf_token, now + SESSION_TTL_SECONDS),
        )
    return token, csrf_token


def create_initial_admin(username: str, password: str) -> tuple[dict[str, Any], str, str]:
    username, password = _validate_credentials(username, password)
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM user_accounts LIMIT 1").fetchone():
            raise ValueError("管理员已初始化，请使用登录页面登录")
        cursor = conn.execute(
            """INSERT INTO user_accounts (username, password_hash, is_admin, permissions)
            VALUES (?, ?, 1, ?)""",
            (username, _hash_password(password), json.dumps(MODULES)),
        )
        user_id = cursor.lastrowid
        row = conn.execute("SELECT * FROM user_accounts WHERE id=?", (user_id,)).fetchone()
        account = _public_account(row)
    token, csrf_token = _new_session(user_id)
    return account, token, csrf_token


def login(username: str, password: str) -> tuple[dict[str, Any], str, str]:
    username, password = _validate_credentials(username, password, require_password=False)
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM user_accounts WHERE username=? COLLATE NOCASE", (username,)
        ).fetchone()
    if row is None or not row["enabled"] or not _verify_password(password, row["password_hash"]):
        raise ValueError("账号或密码错误，或账号已停用")
    token, csrf_token = _new_session(row["id"])
    return _public_account(row), token, csrf_token


def current_session(cookie_header: str | None) -> dict[str, Any] | None:
    if not cookie_header:
        return None
    cookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
        token = cookie[SESSION_COOKIE].value
    except (CookieError, KeyError, TypeError, ValueError):
        return None
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("ascii", errors="ignore")).hexdigest()
    with connect() as conn:
        row = conn.execute(
            """SELECT s.token_hash, s.csrf_token, s.expires_at, u.*
            FROM auth_sessions s JOIN user_accounts u ON u.id=s.user_id
            WHERE s.token_hash=?""",
            (token_hash,),
        ).fetchone()
        if row is None:
            return None
        if row["expires_at"] <= int(time.time()) or not row["enabled"]:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash=?", (token_hash,))
            return None
    return {
        "user": _public_account(row),
        "csrf_token": row["csrf_token"],
        "token_hash": token_hash,
    }


def logout(token_hash: str | None) -> None:
    if not token_hash:
        return
    with connect() as conn:
        conn.execute("DELETE FROM auth_sessions WHERE token_hash=?", (token_hash,))


def list_accounts() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM user_accounts ORDER BY username COLLATE NOCASE").fetchall()
    return [_public_account(row) for row in rows]


def save_account(
    data: dict[str, Any],
    account_id: int | None = None,
    actor_id: int | None = None,
    actor_token_hash: str | None = None,
) -> dict[str, Any]:
    username, password = _validate_credentials(
        data.get("username", ""), data.get("password", ""), require_password=account_id is None
    )
    is_admin = bool(data.get("is_admin", False))
    enabled = bool(data.get("enabled", True))
    raw_permissions = data.get("permissions", [])
    if not isinstance(raw_permissions, list):
        raise ValueError("模块权限格式不正确")
    permissions = list(dict.fromkeys(str(value) for value in raw_permissions))
    if any(module not in MODULES for module in permissions):
        raise ValueError("包含未知的模块权限")
    if is_admin:
        permissions = list(MODULES)
    elif not permissions:
        raise ValueError("普通账号至少需要分配一个模块")

    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute("SELECT * FROM user_accounts WHERE id=?", (account_id,)).fetchone() if account_id else None
        if account_id is not None and existing is None:
            raise ValueError("账号不存在")
        if existing and existing["is_admin"] and existing["enabled"] and (not is_admin or not enabled):
            admins = conn.execute(
                "SELECT COUNT(*) AS c FROM user_accounts WHERE is_admin=1 AND enabled=1"
            ).fetchone()["c"]
            if admins <= 1:
                raise ValueError("至少需要保留一个启用状态的管理员")

        try:
            if existing:
                if password:
                    conn.execute(
                        """UPDATE user_accounts SET username=?, password_hash=?, is_admin=?,
                        permissions=?, enabled=? WHERE id=?""",
                        (username, _hash_password(password), int(is_admin), json.dumps(permissions), int(enabled), account_id),
                    )
                else:
                    conn.execute(
                        """UPDATE user_accounts SET username=?, is_admin=?, permissions=?, enabled=?
                        WHERE id=?""",
                        (username, int(is_admin), json.dumps(permissions), int(enabled), account_id),
                    )
                if actor_id == account_id and actor_token_hash:
                    conn.execute(
                        "DELETE FROM auth_sessions WHERE user_id=? AND token_hash<>?",
                        (account_id, actor_token_hash),
                    )
                else:
                    conn.execute("DELETE FROM auth_sessions WHERE user_id=?", (account_id,))
                saved_id = account_id
            else:
                cursor = conn.execute(
                    """INSERT INTO user_accounts (username, password_hash, is_admin, permissions, enabled)
                    VALUES (?, ?, ?, ?, ?)""",
                    (username, _hash_password(password), int(is_admin), json.dumps(permissions), int(enabled)),
                )
                saved_id = cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            raise ValueError("账号名称已存在") from exc
        row = conn.execute("SELECT * FROM user_accounts WHERE id=?", (saved_id,)).fetchone()
        return _public_account(row)


def remove_account(account_id: int, actor_id: int) -> bool:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM user_accounts WHERE id=?", (account_id,)).fetchone()
        if row is None:
            return False
        if account_id == actor_id:
            raise ValueError("不能删除当前登录的账号")
        if row["is_admin"] and row["enabled"]:
            admins = conn.execute(
                "SELECT COUNT(*) AS c FROM user_accounts WHERE is_admin=1 AND enabled=1"
            ).fetchone()["c"]
            if admins <= 1:
                raise ValueError("至少需要保留一个启用状态的管理员")
        conn.execute("DELETE FROM auth_sessions WHERE user_id=?", (account_id,))
        conn.execute("DELETE FROM user_accounts WHERE id=?", (account_id,))
        return True


def session_cookie(token: str | None) -> str:
    secure = "; Secure" if os.getenv("AUTH_COOKIE_SECURE", "").strip() == "1" else ""
    if token is None:
        return f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"
    return (
        f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; "
        f"Max-Age={SESSION_TTL_SECONDS}{secure}"
    )
