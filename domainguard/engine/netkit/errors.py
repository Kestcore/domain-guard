"""Errors with user-safe messages. Nothing here ever echoes query strings, credentials or file contents."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit


class UtilError(Exception):
    """An error whose message is safe to show to the user and to put in the dataset. `code` is a stable short id."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def redact_url(url: str) -> str:
    """Drop user:password, query string and fragment: signed file URLs (S3, GCS, Dropbox) carry secrets there."""
    try:
        p = urlsplit(url)
    except ValueError:
        return "<invalid url>"
    if not p.scheme or not p.hostname:
        return "<invalid url>"
    name = f"[{p.hostname}]" if ":" in p.hostname else p.hostname     # IPv6 literals keep their brackets
    host = name + (f":{p.port}" if p.port else "") if _port_ok(p) else name
    q = "?<redacted>" if p.query else ""
    path = "/".join("<redacted>" if _looks_secret(seg) else seg for seg in p.path.split("/"))
    return urlunsplit((p.scheme, host, path, "", "")) + q


_SECRET_SEG = re.compile(r"[A-Za-z0-9_\-~.%=]{20,}")


def _looks_secret(seg: str) -> bool:
    """Long path segments mixing letters and digits (share links like /s/<token>/, presigned paths) are treated as
    secrets. Normal slugs ('getting-started-with-the-api') have no digits or are short, and stay readable."""
    core = seg.rsplit(".", 1)[0] if "." in seg[-6:] else seg
    return bool(_SECRET_SEG.fullmatch(core)) and any(c.isdigit() for c in core) and any(c.isalpha() for c in core) \
        and not re.fullmatch(r"[a-z]+(-[a-z0-9]+)*", core)


def _port_ok(p) -> bool:
    try:
        p.port
        return True
    except ValueError:
        return False


_URL_RE = re.compile(r"https?://[^\s'\"<>]+")


def redact_text(text: str, limit: int = 300) -> str:
    """Redact every URL inside a free-text message and cap its length."""
    out = _URL_RE.sub(lambda m: redact_url(m.group(0)), str(text))
    return out if len(out) <= limit else out[: limit - 3] + "..."


def safe_error(exc: BaseException) -> dict:
    """{'code', 'message'} for a dataset item. Unknown exceptions never leak their text (could hold data/secrets)."""
    if isinstance(exc, UtilError):
        return {"code": exc.code, "message": redact_text(exc.message)}
    return {"code": "internal_error", "message": f"Unexpected {type(exc).__name__}; nothing was charged for this item."}
