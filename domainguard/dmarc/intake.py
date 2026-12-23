"""Getting aggregate reports in: from a directory (files .xml/.gz/.zip/.eml) or an IMAP mailbox.

Forensic (RUF) reports are always dropped: a message with a message/feedback-report (RFC 6591 / ARF) or
text/rfc822-headers part ANYWHERE in its MIME tree (all parts, up to the depth/part caps) is classified
'forensic' and nothing from it is stored; only a counter is kept. Aggregate reports forwarded as a
message/rfc822 attachment are unwrapped (the forensic check still covers the inner message).

Robustness (security review 2026-10-14, findings 1 and 5):
- every message/file is processed inside its own try/except: one poison message never stops the run; it is
  counted, and in IMAP marked \\Seen (or moved to `quarantine_folder`) so it is not retried forever;
- the MIME tree is walked iteratively with MAX_DEPTH / MAX_PARTS caps (no unbounded list(walk()));
- reports are stored per message through `sink(reports)`, and a message is flagged/moved only AFTER the sink
  succeeded; a storage failure leaves the message unseen for the next run;
- moving uses UID MOVE when offered, else COPY and, only when COPY answered OK, \\Deleted + UID EXPUNGE of that
  uid (UIDPLUS); without UIDPLUS the message stays flagged \\Deleted and is never expunged by us.
- IMAPS always uses ssl.create_default_context() (certificate and host name verified).
"""
from __future__ import annotations

import email
import email.policy
import imaplib
import os
import ssl
from dataclasses import dataclass, field
from pathlib import Path

from .parser import MAX_INPUT, ReportError, parse_file

MAX_MESSAGE = 15 * 1024 * 1024
MAX_PARTS = 200
MAX_DEPTH = 8
MAX_REPORTS_PER_MESSAGE = 10
MAX_FILES_PER_RUN = 5000
FORENSIC_TYPES = {"message/feedback-report", "text/rfc822-headers"}
REPORT_TYPES = {"application/zip", "application/x-zip-compressed", "application/gzip", "application/x-gzip",
                "text/xml", "application/xml", "application/octet-stream"}
REPORT_SUFFIXES = (".xml", ".gz", ".zip", ".xml.gz")


class TooComplex(Exception):
    pass


class StopRun(Exception):
    """Raised by a sink to end the run early (e.g. the per-run row cap); the current message stays unseen."""


@dataclass
class IntakeResult:
    errors: dict = field(default_factory=dict)       # code -> count (no content, no file names)
    forensic_dropped: int = 0
    messages: int = 0
    poison: int = 0
    reports: int = 0
    stopped: bool = False

    def error(self, code):
        self.errors[code] = self.errors.get(code, 0) + 1


def iter_parts(msg):
    """Iterative, bounded walk over a MIME tree, descending into message/rfc822 attachments."""
    stack, seen = [(msg, 0)], 0
    while stack:
        part, depth = stack.pop()
        seen += 1
        if seen > MAX_PARTS or depth > MAX_DEPTH:
            raise TooComplex()
        yield part
        if part.is_multipart():
            payload = part.get_payload()
            if isinstance(payload, list):
                stack.extend((p, depth + 1) for p in reversed(payload))


def classify_message(raw: bytes):
    """-> ('forensic'|'aggregate'|'other'|'too_large'|'too_complex', [attachment bytes...])."""
    if len(raw) > MAX_MESSAGE:
        return "too_large", []
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    try:
        parts = list(iter_parts(msg))
    except TooComplex:
        return "too_complex", []
    if any(p.get_content_type().lower() in FORENSIC_TYPES for p in parts):
        return "forensic", []
    found = []
    for p in parts:
        if p.is_multipart():
            continue
        ctype = p.get_content_type().lower()
        name = (p.get_filename() or "").lower()
        if ctype in REPORT_TYPES or name.endswith(REPORT_SUFFIXES):
            if ctype == "application/octet-stream" and not name.endswith(REPORT_SUFFIXES):
                continue
            payload = p.get_payload(decode=True)
            if payload and len(payload) <= MAX_INPUT:
                found.append(payload)
            if len(found) >= MAX_REPORTS_PER_MESSAGE:
                break
    return ("aggregate", found) if found else ("other", [])


def reports_of(result: IntakeResult, data: bytes, is_email: bool) -> tuple:
    """-> (status, reports). status: 'ok' | 'forensic' | 'skip' | 'poison'. Never raises."""
    try:
        blobs = [data]
        if is_email:
            kind, blobs = classify_message(data)
            if kind == "forensic":
                result.forensic_dropped += 1
                return "forensic", []
            if kind != "aggregate":
                result.error(kind if kind in ("too_large", "too_complex") else "no_report_attachment")
                return "skip", []
        reps = []
        for blob in blobs:
            try:
                reps.append(parse_file(blob))
            except ReportError as e:
                result.error(e.code)
        return "ok", reps
    except Exception:                       # poison input: count it, never echo its content
        result.poison += 1
        result.error("poison")
        return "poison", []


def from_directory(path: str | os.PathLike, sink) -> IntakeResult:
    """Reads files directly in `path` (not recursive, symlinks skipped). Files are left in place; the store
    de-duplicates."""
    res = IntakeResult()
    base = Path(path)
    files = sorted(p for p in base.iterdir() if p.is_file() and not p.is_symlink())[:MAX_FILES_PER_RUN]
    for p in files:
        name = p.name.lower()
        if not (name.endswith(REPORT_SUFFIXES) or name.endswith(".eml")):
            continue
        if p.stat().st_size > MAX_MESSAGE:
            res.error("too_large")
            continue
        is_email = name.endswith(".eml")
        res.messages += is_email
        status, reps = reports_of(res, p.read_bytes(), is_email)
        if reps:
            try:
                sink(reps)
            except StopRun:
                res.stopped = True
                break
            res.reports += len(reps)
    return res


@dataclass
class ImapConfig:
    host: str
    user: str
    password_env: str = "DOMAINGUARD_IMAP_PASSWORD"   # the password itself only ever lives in the environment
    port: int = 993
    folder: str = "INBOX"
    processed_folder: str | None = None                # move processed mail here (else: flag \\Seen)
    quarantine_folder: str | None = None               # move poison messages here (else: flag \\Seen)
    max_messages: int = 500


def imap_connect(host: str, port: int):
    return imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context())


def _caps(conn) -> set:
    try:
        return {c.upper() if isinstance(c, str) else c.decode().upper() for c in conn.capabilities}
    except Exception:
        return set()


def _move(conn, uid, folder, caps) -> bool:
    """Move one message; True when it is gone from the source folder (or flagged \\Deleted safely)."""
    if "MOVE" in caps:
        typ, _ = conn.uid("MOVE", uid, folder)
        return typ == "OK"
    typ, _ = conn.uid("COPY", uid, folder)
    if typ != "OK":
        return False
    conn.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
    if "UIDPLUS" in caps:
        conn.uid("EXPUNGE", uid)
    return True


def _done(conn, uid, folder, caps):
    if folder and _move(conn, uid, folder, caps):
        return
    conn.uid("STORE", uid, "+FLAGS", "(\\Seen)")


def from_imap(cfg: ImapConfig, sink, connect=imap_connect, env=os.environ) -> IntakeResult:
    """Fetches UNSEEN messages over IMAPS (TLS verified), size-checked before download, one at a time."""
    password = env.get(cfg.password_env)
    if not password:
        raise RuntimeError(f"Set the IMAP password in the environment variable {cfg.password_env}.")
    res = IntakeResult()
    conn = connect(cfg.host, cfg.port)
    try:
        conn.login(cfg.user, password)
        typ, _ = conn.select(cfg.folder)
        if typ != "OK":
            raise RuntimeError("IMAP folder could not be selected.")
        caps = _caps(conn)
        typ, data = conn.uid("SEARCH", None, "UNSEEN")
        uids = (data[0] or b"").split()[: cfg.max_messages] if typ == "OK" else []
        for uid in uids:
            res.messages += 1
            try:
                typ, meta = conn.uid("FETCH", uid, "(RFC822.SIZE)")
                size = _size(meta)
                if size is None or size > MAX_MESSAGE:
                    res.error("too_large")
                    _done(conn, uid, cfg.quarantine_folder, caps)
                    continue
                typ, msg = conn.uid("FETCH", uid, "(BODY.PEEK[])")
                raw = next((m[1] for m in msg or [] if isinstance(m, tuple)), None)
            except (imaplib.IMAP4.error, OSError):
                res.error("fetch_failed")
                continue
            if typ != "OK" or raw is None:
                res.error("fetch_failed")
                continue
            status, reps = reports_of(res, raw, is_email=True)
            if status == "poison":
                _done(conn, uid, cfg.quarantine_folder, caps)
                continue
            if reps:
                try:
                    sink(reps)                 # raises on storage failure: message stays unseen
                except StopRun:
                    res.stopped = True
                    break
                res.reports += len(reps)
            _done(conn, uid, cfg.processed_folder, caps)
    finally:
        try:
            conn.logout()
        except Exception:
            pass
    return res


def _size(meta) -> int | None:
    for m in meta or []:
        line = m if isinstance(m, bytes) else (m[0] if isinstance(m, tuple) else b"")
        if b"RFC822.SIZE" in line:
            try:
                return int(line.split(b"RFC822.SIZE", 1)[1].strip().split(b")")[0].split()[0])
            except (ValueError, IndexError):
                return None
    return None
