"""Local accounts: scrypt password hashes (stdlib), server-side sessions (only a SHA-256 of the token is stored),
per-session CSRF tokens, and a small in-memory rate limiter (single process; see README)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from datetime import timedelta

from .store import Store, iso, utcnow

SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 14, 8, 1
SESSION_DAYS = 14
MIN_PASSWORD = 12


def hash_password(password: str) -> str:
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"Password must have at least {MIN_PASSWORD} characters.")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(SCRYPT_N, SCRYPT_R, SCRYPT_P, base64.b64encode(salt).decode(),
                                          base64.b64encode(dk).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                              dklen=len(base64.b64decode(dk)))
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


_DUMMY = None


def authenticate(store: Store, username: str, password: str):
    """-> user row or None. Spends the same scrypt time for unknown users (no username probing by timing)."""
    global _DUMMY
    user = store.one("SELECT * FROM users WHERE username=?", (username,))
    if user is None:
        if _DUMMY is None:
            _DUMMY = hash_password("x" * MIN_PASSWORD)
        verify_password(password, _DUMMY)
        return None
    return user if verify_password(password, user["pw_hash"]) else None


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(store: Store, user_id: int) -> tuple:
    """-> (token for the cookie, csrf token)."""
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    store.x("DELETE FROM sessions WHERE expires<?", (iso(utcnow()),))
    store.x("INSERT INTO sessions(token_hash, user_id, csrf, expires) VALUES (?,?,?,?)",
            (_h(token), user_id, csrf, iso(utcnow() + timedelta(days=SESSION_DAYS))))
    return token, csrf


def load_session(store: Store, token: str | None):
    """-> (user row, csrf) or (None, None)."""
    if not token or len(token) > 100:
        return None, None
    row = store.one("SELECT s.csrf, s.expires, u.* FROM sessions s JOIN users u ON u.id=s.user_id "
                    "WHERE s.token_hash=?", (_h(token),))
    if row is None or row["expires"] < iso(utcnow()):
        return None, None
    return row, row["csrf"]


def end_session(store: Store, token: str | None):
    if token:
        store.x("DELETE FROM sessions WHERE token_hash=?", (_h(token),))


def csrf_ok(expected: str | None, given: str | None) -> bool:
    return bool(expected) and bool(given) and hmac.compare_digest(expected, given)


class RateLimiter:
    """Sliding window: at most `limit` hits per `window` seconds per key."""

    def __init__(self, limit: int, window: float, clock=time.monotonic):
        self.limit, self.window, self.clock = limit, window, clock
        self.hits: dict = {}
        self.lock = threading.Lock()

    MAX_KEYS = 10000

    def _prune(self, now):
        """Hard memory bound: expired keys go first; if still too many, the oldest keys are dropped."""
        if len(self.hits) <= self.MAX_KEYS:
            return
        self.hits = {k: v for k, v in self.hits.items() if v and v[-1] > now - self.window}
        if len(self.hits) > self.MAX_KEYS:
            keep = sorted(self.hits.items(), key=lambda kv: kv[1][-1])[-self.MAX_KEYS // 2:]
            self.hits = dict(keep)

    def _recent(self, key, now):
        return [t for t in self.hits.get(key, []) if t > now - self.window][-self.limit:]

    def blocked(self, key: str) -> bool:
        with self.lock:
            return len(self._recent(key, self.clock())) >= self.limit

    def hit(self, key: str) -> None:
        now = self.clock()
        with self.lock:
            self._prune(now)
            self.hits[key] = self._recent(key, now) + [now]

    def allow(self, key: str) -> bool:
        now = self.clock()
        with self.lock:
            self._prune(now)
            q = self._recent(key, now)
            if len(q) >= self.limit:
                self.hits[key] = q
                return False
            q.append(now)
            self.hits[key] = q
            return True
