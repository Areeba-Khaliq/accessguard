"""Authentication, sessions, CSRF, password hashing and role checks."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass

from fastapi import Request

from app import audit
from app.db import app_db
from app.models import ROLE_LABEL, ROLE_RANK

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a random salt. Format: ``scrypt$n$r$p$salt_hex$hash_hex``."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time check of ``password`` against a stored scrypt hash."""
    try:
        scheme, n, r, p, salt_hex, hash_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode(), salt=bytes.fromhex(salt_hex), n=int(n), r=int(r), p=int(p), dklen=32
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), hash_hex)


# ---------------------------------------------------------------------------- users & sessions

NON_HUMAN_ACTORS = frozenset({"", "agent", "system", "executor", "worker"})
CSRF_FIELD = "csrf_token"
CSRF_HEADER = "x-csrf-token"


@dataclass(frozen=True)
class User:
    """A logged-in human."""

    id: int
    username: str
    role: str

    def has_role(self, minimum: str) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[minimum]

    @property
    def role_label(self) -> str:
        return ROLE_LABEL[self.role]


class NotAuthenticated(Exception):
    """Raised when a route needs a logged-in user and there is none."""


class Forbidden(Exception):
    """Raised (after auditing) when a user lacks the role for an action."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class CSRFError(Exception):
    """Raised when a state-changing request lacks a valid CSRF token."""


def authenticate(username: str, password: str) -> User | None:
    """Check credentials against the users table."""
    with app_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        # Spend comparable time so usernames cannot be probed by timing.
        verify_password(password, hash_password("timing-equaliser"))
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    return User(row["id"], row["username"], row["role"])


def user_by_name(username: str) -> User | None:
    """Look up a user by username (None if missing)."""
    with app_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return User(row["id"], row["username"], row["role"]) if row else None


def login_session(request: Request, user: User) -> None:
    """Start a fresh session (prevents fixation) with a new CSRF token."""
    request.session.clear()
    request.session["uid"] = user.id
    request.session["csrf"] = secrets.token_urlsafe(32)


def current_user(request: Request) -> User | None:
    """The user bound to this session, or None."""
    uid = request.session.get("uid")
    if not uid:
        return None
    try:
        with app_db() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    except Exception:  # noqa: BLE001 - e.g. during a demo reset; treat as logged out
        return None
    if row is None:
        request.session.clear()
        return None
    return User(row["id"], row["username"], row["role"])


def require_user(request: Request) -> User:
    """FastAPI dependency: the logged-in user or ``NotAuthenticated``."""
    user = current_user(request)
    if user is None:
        raise NotAuthenticated()
    request.state.user = user
    return user


def record_forbidden(user: User | None, attempted: str, reason: str, entity_type: str = "route",
                     entity_id: str | int = "") -> None:
    """Write ``human:forbidden_attempt`` to the audit chain."""
    with app_db() as conn:
        audit.append(conn, user.username if user else "anonymous", "human", "forbidden_attempt", entity_type,
                     entity_id, {"attempted": attempted, "reason": reason,
                                 "role": user.role if user else None})


def require_role(minimum: str):
    """Dependency factory: require at least ``minimum`` role, auditing and refusing otherwise."""

    def dep(request: Request) -> User:
        user = require_user(request)
        if not user.has_role(minimum):
            reason = f"Requires role {ROLE_LABEL[minimum]}; you are {user.role_label}."
            record_forbidden(user, f"{request.method} {request.url.path}", reason)
            raise Forbidden(reason)
        return user

    return dep


def csrf_token(request: Request) -> str:
    """The session's CSRF token (created on first use)."""
    token = request.session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


async def csrf_protect(request: Request) -> None:
    """App-wide dependency: every state-changing request must echo the session's CSRF token."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    expected = request.session.get("csrf")
    supplied = request.headers.get(CSRF_HEADER)
    if not supplied:
        ctype = request.headers.get("content-type", "")
        if ctype.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
            form = await request.form()
            value = form.get(CSRF_FIELD)
            supplied = value if isinstance(value, str) else None
    if not expected or not supplied or not hmac.compare_digest(str(expected), str(supplied)):
        user = current_user(request)
        record_forbidden(user, f"{request.method} {request.url.path}", "missing or invalid CSRF token")
        raise CSRFError()


class RateLimiter:
    """Tiny in-memory sliding-window limiter (single process, so this is sufficient)."""

    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, bucket: str, limit: int, window_s: float = 60.0) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits.setdefault((bucket, key), deque())
            while q and now - q[0] > window_s:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


rate_limiter = RateLimiter()


def client_ip(request: Request) -> str:
    """Client address (uvicorn's proxy-headers handling sets this from Caddy's X-Forwarded-For)."""
    return request.client.host if request.client else "unknown"
