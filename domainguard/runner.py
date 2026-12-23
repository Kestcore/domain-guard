"""Run the engine for one domain. Ported from the actor's src/run.py: check_domain(), norm_domain(), Probes, with the
Apify-specific input/charging/store code removed. Domains are checked one at a time (no parallel workers)."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from . import __version__
from .engine import checks
from .engine.dnswire import DnsFailure, Resolver
from .engine.netkit.errors import UtilError
from .engine.netkit.http import Fetcher, default_resolver
from .engine.scoring import fix_list, grade, score

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")
SELECTOR_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9\-_.]{0,62}$")
# RFC 6761 / 6762 / 7686 / 8375 special-use names and widely used private pseudo-TLDs: never public, never checked
SPECIAL_TLDS = frozenset(("local", "internal", "localhost", "arpa", "test", "invalid", "example", "onion", "lan",
                          "home", "corp", "localdomain", "intranet", "private", "alt"))

DEFAULT_CFG = {"dkimSelectors": [], "dnsResolver": "system", "certWarnDays": 21, "domainWarnDays": 30,
               "checkLegacyTls": False, "checkWww": False, "perHostDelayMs": 1000, "timeoutSecs": 15}


def norm_domain(value) -> str | None:
    if not isinstance(value, str):
        return None
    d = value.strip().lower()
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].rstrip(".")
    if "@" in d or ":" in d:
        return None
    try:
        d = d.encode("idna").decode("ascii") if not d.isascii() else d
    except UnicodeError:
        return None
    if not DOMAIN_RE.match(d) or d.rsplit(".", 1)[-1] in SPECIAL_TLDS:
        return None
    return d


def domain_dns_budget(cfg: dict) -> float:
    return float(min(120, cfg["timeoutSecs"] * 4))


class Probes:
    """Everything that touches the network, injectable for tests."""

    def __init__(self, resolver=None, fetcher=None, tls_handshake=checks.tls_handshake, ip_resolver=None,
                 legacy_capable=checks.legacy_client_capable):
        self.resolver, self.fetcher = resolver, fetcher
        self.tls_handshake, self.ip_resolver, self.legacy_capable = tls_handshake, ip_resolver, legacy_capable


def live_probes(cfg: dict) -> Probes:
    p = Probes(resolver=Resolver(mode=cfg["dnsResolver"], timeout=min(5.0, cfg["timeoutSecs"])),
               fetcher=Fetcher(agent_token="DomainGuard", version=__version__, timeout=float(cfg["timeoutSecs"])),
               ip_resolver=default_resolver)
    p.fetcher.min_delay = cfg["perHostDelayMs"] / 1000
    # FOUNDER: put the public project URL here once the repository exists
    p.fetcher.user_agent = f"Mozilla/5.0 (compatible; DomainGuard/{__version__}; self-hosted monitor)"
    return p


def check_domain(p: Probes, domain: str, cfg: dict, now: datetime, rdap_cache: dict) -> dict:
    """Blocking. -> full result dict. Raises UtilError/DnsFailure only when the domain cannot be checked at all."""
    tlds = checks.bootstrap_tlds(checks.load_bootstrap(p.fetcher, rdap_cache))
    if tlds and domain.rsplit(".", 1)[-1] not in tlds:
        raise UtilError("unknown_tld", f"The TLD of {domain} is not in the IANA RDAP registry; not a public domain.")
    if hasattr(p.resolver, "start_domain"):
        p.resolver.start_domain(domain_dns_budget(cfg))
    findings, res = [], {}
    res["dns"], f = checks.check_dns(p.resolver, domain)
    findings += f
    mx_hosts = [m.split(" ", 1)[1] for m in res["dns"]["mx"] or []]
    email = {}
    for key, fn in (("spf", lambda: checks.check_spf(p.resolver, domain)),
                    ("dmarc", lambda: checks.check_dmarc(p.resolver, domain)),
                    ("dkim", lambda: checks.check_dkim(p.resolver, domain, cfg["dkimSelectors"])),
                    ("mtaSts", lambda: checks.check_mta_sts(p.resolver, p.fetcher, domain, mx_hosts)),
                    ("tlsRpt", lambda: checks.check_tlsrpt(p.resolver, domain)),
                    ("bimi", lambda: checks.check_bimi(p.resolver, domain))):
        email[key], f = fn()
        findings += f
    res["email"] = email
    tmo = float(cfg["timeoutSecs"])
    if res["dns"]["a"] or res["dns"]["aaaa"]:
        res["tls"], f = checks.check_tls(domain, p.ip_resolver, now, cfg["certWarnDays"], cfg["checkLegacyTls"],
                                         timeout=tmo, handshake=p.tls_handshake, legacy_capable=p.legacy_capable)
        findings += f
        res["http"], f = checks.check_http(p.fetcher, domain)
        findings += [x for x in f if not (x["code"] == "http_unreachable" and any(y["code"] == "tls_unreachable" for y in findings))]
        if cfg["checkWww"]:
            www, f = checks.check_tls("www." + domain, p.ip_resolver, now, cfg["certWarnDays"], False,
                                      timeout=tmo, handshake=p.tls_handshake, legacy_capable=p.legacy_capable)
            res["tlsWww"] = www
            findings += [dict(x, detail=("www: " + x.get("detail", "")).strip()) for x in f]
    elif res["dns"]["a"] is None and res["dns"]["aaaa"] is None:      # unknown addresses: TLS/HTTP unknown too
        res["tls"] = {"valid": None, "error": "address lookup failed"}
        res["http"] = {"headers": None, "error": "address lookup failed"}
    else:
        res["tls"], res["http"] = None, None
    res["registration"], f = checks.check_rdap(p.fetcher, domain, rdap_cache, now, cfg["domainWarnDays"])
    findings += f
    uniq = {}
    for x in findings:
        uniq.setdefault(x["code"], x)
    findings = list(uniq.values())
    pts = score(findings)
    return {"domain": domain, "status": "ok", "score": pts, "grade": grade(pts), "fixes": fix_list(findings),
            "findings": findings, **res, "checkedAt": now.isoformat(timespec="seconds"), "error": None}


def safe_check(p: Probes, domain: str, cfg: dict, now: datetime | None = None, rdap_cache: dict | None = None) -> dict:
    """check_domain that never raises: a domain that cannot be checked returns status='error' with a safe code."""
    now = now or datetime.now(timezone.utc)
    try:
        return check_domain(p, domain, cfg, now, rdap_cache if rdap_cache is not None else {})
    except UtilError as e:
        return {"domain": domain, "status": "error", "error": e.code, "message": str(e)[:300],
                "checkedAt": now.isoformat(timespec="seconds")}
    except DnsFailure as e:
        return {"domain": domain, "status": "error", "error": "dns_failure", "message": str(e)[:300],
                "checkedAt": now.isoformat(timespec="seconds")}
