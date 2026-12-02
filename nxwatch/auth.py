"""Users, password hashing (argon2id), login sessions and the first admin account."""

import hashlib
import logging
import re
import secrets
import threading
import time
from datetime import datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import config, db

log = logging.getLogger("nxwatch.auth")

ROLES = {"admin": "Admin", "readonly": "Read-only"}
MIN_PASSWORD_LENGTH = 12
USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._@-]{1,63}$")
SESSION_COOKIE = "nxwatch_session"

# argon2id with the library's defaults (RFC 9106 low-memory profile: t=3, m=64 MiB, p=4).
hasher = PasswordHasher()
# Used to keep login timing the same whether or not a username exists.
_DUMMY_HASH = hasher.hash(secrets.token_urlsafe(16))


class AuthError(ValueError):
    pass


def hash_password(password: str) -> str:
    return hasher.hash(password)


def generate_password() -> str:
    """A random password of 20 URL-safe characters (about 120 bits)."""
    return secrets.token_urlsafe(15)


def check_password_rules(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Passwords need at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password) > 1024:
        raise AuthError("That password is too long.")


def check_username(username: str) -> str:
    username = username.strip()
    if not USERNAME_RE.match(username):
        raise AuthError("Usernames have 2–64 characters: letters, digits and . _ @ - (not at the start).")
    return username


# Users -------------------------------------------------------------------------------
def count_admins(conn) -> int:
    return conn.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]


def get_user(conn, user_id: int):
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    return dict(row) if row else None


def list_users(conn) -> list:
    return [dict(r) for r in conn.execute("SELECT * FROM users ORDER BY lower(username)")]


def create_user(conn, username: str, password: str, role: str, must_change: bool = False) -> int:
    username = check_username(username)
    if role not in ROLES:
        raise AuthError("Choose a role.")
    check_password_rules(password)
    if conn.execute("SELECT 1 FROM users WHERE lower(username)=lower(?)", (username,)).fetchone():
        raise AuthError(f"The username {username} is already taken.")
    cur = conn.execute(
        "INSERT INTO users (username, password_hash, role, must_change, created_at) VALUES (?, ?, ?, ?, ?)",
        (username, hash_password(password), role, int(must_change), db.now()),
    )
    return cur.lastrowid


def set_password(conn, user_id: int, password: str, must_change: bool = False) -> None:
    check_password_rules(password)
    conn.execute(
        "UPDATE users SET password_hash=?, must_change=? WHERE id=?",
        (hash_password(password), int(must_change), user_id),
    )
    # Signing in again is required everywhere after a password change.
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))


def set_role(conn, user_id: int, role: str) -> None:
    if role not in ROLES:
        raise AuthError("Choose a role.")
    user = get_user(conn, user_id)
    if not user:
        raise AuthError("That user no longer exists.")
    if user["role"] == "admin" and role != "admin" and count_admins(conn) <= 1:
        raise AuthError("NXwatch needs at least one admin. Make another user an admin first.")
    conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))


def delete_user(conn, user_id: int) -> None:
    user = get_user(conn, user_id)
    if not user:
        raise AuthError("That user no longer exists.")
    if user["role"] == "admin" and count_admins(conn) <= 1:
        raise AuthError("NXwatch needs at least one admin, so the last admin can't be deleted.")
    conn.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    conn.execute("DELETE FROM users WHERE id=?", (user_id,))


def authenticate(conn, username: str, password: str):
    """Return the user for a correct username and password, else None."""
    row = conn.execute("SELECT * FROM users WHERE lower(username)=lower(?)", (username.strip(),)).fetchone()
    if row is None:
        try:
            hasher.verify(_DUMMY_HASH, password)
        except VerificationError:
            pass
        return None
    try:
        hasher.verify(row["password_hash"], password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return None
    if hasher.check_needs_rehash(row["password_hash"]):
        conn.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(password), row["id"]))
    return dict(row)


# Sessions ----------------------------------------------------------------------------
def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(conn, user_id: int) -> str:
    """Start a session and return the token for the cookie. Only its hash is stored."""
    token = secrets.token_urlsafe(32)
    now = datetime.now(config.TZ).replace(microsecond=0)
    expires = now + timedelta(days=config.SESSION_DAYS)
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now.isoformat(),))
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (_token_hash(token), user_id, now.isoformat(), expires.isoformat()),
    )
    conn.execute("UPDATE users SET last_login=? WHERE id=?", (now.isoformat(), user_id))
    return token


def session_user(conn, token: str):
    if not token:
        return None
    row = conn.execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash=? AND s.expires_at > ?",
        (_token_hash(token), db.now()),
    ).fetchone()
    return dict(row) if row else None


def end_session(conn, token: str) -> None:
    if token:
        conn.execute("DELETE FROM sessions WHERE token_hash=?", (_token_hash(token),))


# First admin -------------------------------------------------------------------------
def ensure_admin() -> None:
    """Create the first admin when there are no users, and log its password."""
    with db.session() as conn:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        if config.USERNAME and config.PASSWORD:
            try:
                create_user(conn, config.USERNAME, config.PASSWORD, "admin")
                log.warning("Created admin user %r from NXWATCH_USERNAME and NXWATCH_PASSWORD.", config.USERNAME)
                return
            except AuthError as exc:
                log.warning("Ignoring NXWATCH_USERNAME/NXWATCH_PASSWORD: %s", exc)
        password = generate_password()
        create_user(conn, "admin", password, "admin", must_change=True)
    banner(
        "NXwatch first start: an admin account was created.",
        f"  Username: admin\n  Password: {password}\n",
        "Sign in and choose a new password; you will be asked to.",
    )


def banner(title: str, body: str, footer: str) -> None:
    line = "=" * 64
    text = f"\n{line}\n{title}\n\n{body}\n{footer}\n{line}\n"
    print(text, flush=True)


def reset_password(username: str) -> str:
    """Give a user a new random password (used by the command-line tool)."""
    with db.session() as conn:
        row = conn.execute("SELECT id FROM users WHERE lower(username)=lower(?)", (username,)).fetchone()
        if row is None:
            raise AuthError(f"There is no user called {username}.")
        password = generate_password()
        set_password(conn, row["id"], password, must_change=True)
    return password


# Login rate limiting -----------------------------------------------------------------
class LoginLimiter:
    """Slow down password guessing: at most 10 failed logins per client and 15 minutes."""

    def __init__(self, limit: int = 10, window: int = 900):
        self.limit = limit
        self.window = window
        self.failures = {}
        self.lock = threading.Lock()

    def _recent(self, key: str):
        now = time.monotonic()
        stamps = [t for t in self.failures.get(key, []) if now - t < self.window]
        self.failures[key] = stamps
        return stamps

    def blocked(self, key: str) -> bool:
        with self.lock:
            return len(self._recent(key)) >= self.limit

    def fail(self, key: str) -> None:
        with self.lock:
            self._recent(key).append(time.monotonic())

    def reset(self, key: str) -> None:
        with self.lock:
            self.failures.pop(key, None)


limiter = LoginLimiter()
