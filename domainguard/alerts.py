"""Alert delivery: email (SMTP), Slack incoming webhook, generic JSON webhook (optionally HMAC-signed).

Secrets never live in the database or in code: a channel config names ENVIRONMENT VARIABLES (`url_env`,
`secret_env`; SMTP `password_env` in the config file). Webhook targets go through the engine's SSRF guard (public
addresses only, connection pinned to the checked IP, no redirects). Error texts stored in the outbox are
redacted. Tests inject fake senders; nothing here is called on import.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import smtplib
import ssl
import time
from dataclasses import dataclass
from email.message import EmailMessage
from urllib.parse import urlsplit

from .engine.netkit.errors import UtilError, redact_text
from .engine.netkit.http import _PinnedHTTPS, resolve_public
from .store import Store, iso, utcnow

LEVEL_RANK = {"info": 1, "warning": 2, "critical": 3}
SLACK_HOSTS = ("hooks.slack.com",)


@dataclass
class SmtpConfig:
    host: str
    port: int = 587
    user: str | None = None
    password_env: str = "DOMAINGUARD_SMTP_PASSWORD"
    sender: str = "domain-guard@localhost"
    starttls: bool = True


def render_text(payload: dict, brand: str) -> tuple:
    n = len(payload["domains"])
    subject = f"[{brand}] {payload['level'].upper()}: changes on {n} domain{'s' if n != 1 else ''}"
    lines = [subject, ""]
    for d in payload["domains"]:
        lines.append(f"{d['domain']} (grade {d.get('grade') or '-'})")
        for c in d["changes"]:
            lines.append(f"  - [{c['severity']}] {c['message']}")
        lines.append("")
    return subject, "\n".join(lines)


def https_post_json(url: str, body: bytes, headers: dict, resolver=None, timeout: float = 10.0) -> int:
    """POST to a public https URL only; the connection is pinned to the IP that passed the SSRF check."""
    if urlsplit(url).scheme != "https":
        raise UtilError("invalid_url", "Webhook URLs must use https://.")
    host, ip = resolve_public(url, resolver) if resolver else resolve_public(url)
    p = urlsplit(url)
    conn = _PinnedHTTPS(host, p.port or 443, ip, timeout)
    try:
        conn.request("POST", (p.path or "/") + ("?" + p.query if p.query else ""), body=body,
                     headers={"Content-Type": "application/json", "User-Agent": "domain-guard", **headers})
        resp = conn.getresponse()
        resp.read(4096)
        return resp.status
    finally:
        conn.close()


def _env(env, name, what):
    v = env.get(name or "")
    if not v:
        raise UtilError("missing_secret", f"{what}: set the environment variable named in the channel config.")
    return v


class Senders:
    """Real network senders. Replace in tests."""

    def __init__(self, smtp: SmtpConfig | None = None, env=os.environ, post=https_post_json, smtp_factory=None):
        self.smtp, self.env, self.post = smtp, env, post
        self.smtp_factory = smtp_factory or (lambda cfg: smtplib.SMTP(cfg.host, cfg.port, timeout=20))

    def email(self, cfg: dict, subject: str, text: str):
        if not self.smtp:
            raise UtilError("no_smtp", "No [smtp] section in the config file.")
        to = [a for a in cfg.get("to", []) if isinstance(a, str) and "@" in a][:20]
        if not to:
            raise UtilError("invalid_channel", "Email channel without recipients.")
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.smtp.sender, ", ".join(to), subject
        msg.set_content(text)
        s = self.smtp_factory(self.smtp)
        try:
            if self.smtp.starttls:
                s.starttls(context=ssl.create_default_context())
            if self.smtp.user:
                s.login(self.smtp.user, _env(self.env, self.smtp.password_env, "SMTP password"))
            s.send_message(msg)
        finally:
            s.quit()

    def slack(self, cfg: dict, subject: str, text: str):
        url = _env(self.env, cfg.get("url_env"), "Slack webhook URL")
        if urlsplit(url).hostname not in SLACK_HOSTS:
            raise UtilError("invalid_channel", "Slack webhook URL must be on hooks.slack.com.")
        status = self.post(url, json.dumps({"text": text[:3500]}).encode(), {})
        if status >= 300:
            raise UtilError("delivery_failed", f"Slack answered HTTP {status}.")

    def webhook(self, cfg: dict, payload: dict):
        url = _env(self.env, cfg.get("url_env"), "Webhook URL")
        body = json.dumps({"source": "domain-guard", "sentAt": iso(utcnow()), **payload}).encode()
        headers = {}
        if cfg.get("secret_env"):
            secret = _env(self.env, cfg["secret_env"], "Webhook secret")
            ts = str(int(time.time()))
            sig = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            headers = {"X-DomainGuard-Timestamp": ts, "X-DomainGuard-Signature": "sha256=" + sig}
        status = self.post(url, body, headers)
        if status >= 300:
            raise UtilError("delivery_failed", f"Webhook answered HTTP {status}.")


def deliver(store: Store, senders: Senders, dry_run: bool = False) -> list:
    """Send pending outbox entries to every channel of the workspace whose min_level is met.
    -> [(outbox_id, channel_kind, 'sent'|'dry_run'|'skipped'|'error:<code>')]. An entry is marked delivered when
    every applicable channel succeeded; otherwise attempts is incremented (max 5)."""
    log = []
    for item in store.pending_alerts():
        ws = store.workspace(item["workspace_id"])
        payload = json.loads(item["payload"])
        subject, text = render_text(payload, ws["brand_name"] or ws["name"])
        ok, errors = True, []
        for ch in store.channels(item["workspace_id"]):
            if LEVEL_RANK.get(item["level"], 0) < LEVEL_RANK.get(ch["min_level"], 2):
                log.append((item["id"], ch["kind"], "skipped"))
                continue
            if dry_run:
                log.append((item["id"], ch["kind"], "dry_run"))
                continue
            cfg = json.loads(ch["config"])
            try:
                if ch["kind"] == "email":
                    senders.email(cfg, subject, text)
                elif ch["kind"] == "slack":
                    senders.slack(cfg, subject, text)
                elif ch["kind"] == "webhook":
                    senders.webhook(cfg, payload)
                else:
                    raise UtilError("invalid_channel", "Unknown channel kind.")
                log.append((item["id"], ch["kind"], "sent"))
            except UtilError as e:
                ok = False
                errors.append(f"{ch['kind']}: {e.code}")
                log.append((item["id"], ch["kind"], "error:" + e.code))
            except (OSError, smtplib.SMTPException) as e:
                ok = False
                errors.append(f"{ch['kind']}: {type(e).__name__}")
                log.append((item["id"], ch["kind"], "error:" + type(e).__name__))
        if dry_run:
            continue
        if ok:
            store.x("UPDATE outbox SET delivered=?, attempts=attempts+1 WHERE id=?", (iso(utcnow()), item["id"]))
        else:
            store.x("UPDATE outbox SET attempts=attempts+1, last_error=? WHERE id=?",
                    (redact_text("; ".join(errors)), item["id"]))
    return log
