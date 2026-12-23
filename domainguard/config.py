"""Config file (TOML). Secrets are never in this file: it names environment variables (`password_env`)."""
from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field

from .alerts import SmtpConfig
from .dmarc.intake import ImapConfig
from .runner import DEFAULT_CFG

CHECK_KEYS = {"dnsResolver": ("system", "cloudflare", "google"), "certWarnDays": (1, 180), "domainWarnDays": (1, 365),
              "checkLegacyTls": bool, "checkWww": bool, "perHostDelayMs": (500, 10000), "timeoutSecs": (5, 60)}
SECRET_WORDS = ("password", "secret", "token", "apikey", "api_key")


@dataclass
class Config:
    db: str = "domainguard.sqlite3"
    checks: dict = field(default_factory=lambda: dict(DEFAULT_CFG))
    smtp: SmtpConfig | None = None
    imap: ImapConfig | None = None
    dmarc_dir: str | None = None
    dmarc_default_workspace: str | None = None   # single-tenant: reports for unmonitored domains go here
    interval_hours: float = 24.0
    dmarc_interval_minutes: float = 60.0


def _validate_checks(raw: dict) -> dict:
    out = dict(DEFAULT_CFG)
    for k, v in raw.items():
        rule = CHECK_KEYS.get(k)
        if rule is None:
            raise ValueError(f"Unknown key in [checks]: {k}")
        if rule is bool:
            if not isinstance(v, bool):
                raise ValueError(f"[checks] {k} must be true/false")
        elif isinstance(rule[0], str):
            if v not in rule:
                raise ValueError(f"[checks] {k} must be one of {rule}")
        elif not (isinstance(v, int) and rule[0] <= v <= rule[1]):
            raise ValueError(f"[checks] {k} must be an integer {rule[0]}-{rule[1]}")
        out[k] = v
    return out


def _no_inline_secrets(section: str, raw: dict):
    for k in raw:
        if any(w in k.lower() for w in SECRET_WORDS) and not k.lower().endswith("_env"):
            raise ValueError(f"[{section}] {k}: put secrets in an environment variable and name it with {k}_env.")


def load(path: str | None = None) -> Config:
    path = path or os.environ.get("DOMAINGUARD_CONFIG")
    raw = {}
    if path:
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
    cfg = Config(db=os.environ.get("DOMAINGUARD_DB") or raw.get("db") or "domainguard.sqlite3")
    cfg.checks = _validate_checks(raw.get("checks", {}))
    if "smtp" in raw:
        _no_inline_secrets("smtp", raw["smtp"])
        cfg.smtp = SmtpConfig(**raw["smtp"])
    if "imap" in raw:
        _no_inline_secrets("imap", raw["imap"])
        cfg.imap = ImapConfig(**raw["imap"])
    d = raw.get("dmarc", {})
    cfg.dmarc_dir = d.get("dir")
    cfg.dmarc_default_workspace = d.get("default_workspace")
    s = raw.get("schedule", {})
    cfg.interval_hours = float(s.get("interval_hours", 24))
    cfg.dmarc_interval_minutes = float(s.get("dmarc_interval_minutes", 60))
    if not (0.25 <= cfg.interval_hours <= 168 and 5 <= cfg.dmarc_interval_minutes <= 1440):
        raise ValueError("[schedule] interval_hours must be 0.25-168 and dmarc_interval_minutes 5-1440.")
    return cfg
