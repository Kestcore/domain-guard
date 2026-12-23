"""The individual checks. Each takes injected network helpers (DNS resolver, utilkit Fetcher, TLS handshake) and
returns (data, findings). Network trouble on one sub-check becomes data ('error', or None = unknown) or a finding
marked network=True, never an exception, except on the domain's own first lookup (then the whole domain is an error
and free). Unknown is never reported as absent."""
from __future__ import annotations

import json
import os
import re
import socket
import ssl
from datetime import datetime, timezone

from .netkit.errors import UtilError
from .netkit.http import _origin, decode_body, resolve_public

from .dnswire import DnsFailure
from .scoring import finding

COMMON_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "dkim", "mail",
                         "smtp", "zoho", "mxvault", "protonmail", "fm1", "everlytickey1")
SPF_LOOKUP_LIMIT = 10
SPF_VOID_LIMIT = 2
SPF_MAX_EXPANSION = 25        # stop following includes after this many lookups (the record already fails at 11)
HSTS_PRELOAD_MAX_AGE = 31536000
HSTS_MIN_AGE = 15768000
DMARC_STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}
NETWORK_CODES = ("network_error", "timeout", "dns_error", "request_budget")

# Second-level public suffixes common enough to matter for the organizational domain (DMARC, CAA, RDAP). A short
# list on purpose (no network fetch of the full Public Suffix List): unknown multi-label suffixes fall back to the
# last two labels, which is right for nearly all gTLD and most ccTLD registrations.
MULTI_SUFFIXES = frozenset("""co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk sch.uk nhs.uk com.au net.au org.au
edu.au gov.au asn.au id.au co.nz org.nz net.nz govt.nz ac.nz co.jp ne.jp or.jp ac.jp go.jp com.br net.br org.br
gov.br com.cn net.cn org.cn gov.cn co.in net.in org.in firm.in gen.in ind.in co.za org.za gov.za com.mx org.mx
gob.mx com.tr org.tr gov.tr co.kr or.kr com.sg org.sg gov.sg com.hk org.hk gov.hk com.tw org.tw gov.tw co.il org.il
ac.il com.ar gov.ar com.pl net.pl org.pl co.id or.id com.my org.my com.ua org.ua com.ph com.vn com.pk com.ng
com.eg com.sa com.co com.pe com.ec co.th in.th com.ro co.ve com.uy""".split())


def registered_domain(domain: str) -> str:
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _q(res, name, rtype):
    """Records of a lookup, [] for NXDOMAIN/NODATA. DnsFailure propagates."""
    a = res.query(name, rtype)
    return a.records if a.exists else []


def _soft(res, name, rtype):
    """Like _q but a resolver failure gives None (unknown) instead of raising."""
    try:
        return _q(res, name, rtype)
    except DnsFailure:
        return None


# ------------------------------------------------------------------ DNS
def find_caa(res, domain: str) -> tuple:
    """RFC 8659 section 3: the relevant CAA set is the first non-empty one climbing from the name towards the
    registered domain. -> (records | None if unknown, source name | None)."""
    labels = domain.split(".")
    top = registered_domain(domain)
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        recs = _soft(res, name, "CAA")
        if recs is None:
            return None, None
        if recs:
            return sorted(f"{c['flags']} {c['tag']} \"{c['value']}\"" for c in recs), name
        if name == top:
            break
    return [], None


def check_dns(res, domain: str) -> tuple:
    first = res.query(domain, "NS")          # DnsFailure here = domain cannot be checked at all
    if first.rcode == "NXDOMAIN":
        raise UtilError("nxdomain", f"{domain} does not exist in DNS (NXDOMAIN).")
    ns = sorted(first.records)
    a = _soft(res, domain, "A")
    aaaa = _soft(res, domain, "AAAA")
    mx_raw = _soft(res, domain, "MX")
    mx = sorted(f"{p} {h}" for p, h in mx_raw) if mx_raw is not None else None
    caa, caa_src = find_caa(res, domain)
    ds = _soft(res, domain, "DS")
    validates = res.validates() if hasattr(res, "validates") else None
    ad = None
    if ds and validates:
        try:
            ad = res.query(domain, "A").ad
        except DnsFailure:
            ad = None
    data = {"ns": ns, "a": sorted(a) if a is not None else None, "aaaa": sorted(aaaa) if aaaa is not None else None,
            "mx": mx, "caa": caa, "caaSource": caa_src,
            "dnssec": {"dsPresent": bool(ds) if ds is not None else None,
                       "validated": ad if ds else None, "resolverValidates": validates}}
    f = []
    if a == [] and aaaa == []:
        f.append(finding("dns_no_address"))
    if 0 < len(ns) < 2:
        f.append(finding("dns_single_ns"))
    if caa == []:
        f.append(finding("dns_no_caa"))
    if ds == []:
        f.append(finding("dnssec_missing"))
    elif ds and validates and ad is False:
        f.append(finding("dnssec_not_validated"))
    if mx == []:
        f.append(finding("mx_missing"))
    return data, f


# ------------------------------------------------------------------ SPF
SPF_TERM = re.compile(r"^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?:([:/])(.*))?$", re.I)
SPF_MOD = re.compile(r"^([a-z][a-z0-9_.\-]*)=(.*)$", re.I)
LOOKUP_MECHS = ("include", "a", "mx", "ptr", "exists")


def spf_records(txts: list) -> list:
    return [t for t in txts if t.lower().startswith("v=spf1") and (len(t) == 6 or t[6] == " ")]


def parse_spf(record: str) -> dict:
    """-> {terms: [(qualifier, mech, arg)], redirect, errors: [term], all: qualifier|None, ptr: bool}
    Unknown modifiers (name=value) are ignored as RFC 7208 section 6 requires; redirect= and exp= may appear once."""
    out = {"terms": [], "redirect": None, "errors": [], "all": None, "ptr": False}
    seen_mods = set()
    for term in record.split()[1:]:
        m = SPF_TERM.match(term)
        if m:
            q, mech, sep, arg = m.group(1) or "+", m.group(2).lower(), m.group(3), m.group(4)
            if (mech in ("include", "exists") and (sep != ":" or not arg)) or (mech in ("ip4", "ip6") and (sep != ":" or not arg)) \
                    or (mech == "all" and sep):
                out["errors"].append(term)
                continue
            out["terms"].append((q, mech, arg))
            if mech == "all":
                out["all"] = q
            if mech == "ptr":
                out["ptr"] = True
            continue
        m = SPF_MOD.match(term)
        if m:
            name = m.group(1).lower()
            if name in ("redirect", "exp"):
                if name in seen_mods or not m.group(2):
                    out["errors"].append(term)
                    continue
                seen_mods.add(name)
                if name == "redirect":
                    out["redirect"] = m.group(2)
            continue
        out["errors"].append(term)
    return out


def count_spf_lookups(res, record: str, seen=None, budget=None) -> dict:
    """Count DNS-querying terms recursively (include/redirect bodies included), RFC 7208 section 4.6.4.
    Include/redirect targets without exactly one SPF record are permerrors; empty answers are void lookups.
    Only DNS is used (the included domains are looked up through the resolver, never contacted)."""
    seen = seen if seen is not None else set()
    budget = budget if budget is not None else {"left": SPF_MAX_EXPANSION}
    spf = parse_spf(record)
    out = {"lookups": 0, "errors": list(spf["errors"]), "permerrors": [], "voids": 0, "ptr": spf["ptr"]}
    targets = []
    for _q_, mech, arg in spf["terms"]:
        if mech in LOOKUP_MECHS:
            out["lookups"] += 1
            if mech == "include":
                targets.append(arg)
    if spf["redirect"] and spf["all"] is None:
        out["lookups"] += 1
        targets.append(spf["redirect"])
    for t in targets:
        t = t.lower().rstrip(".")
        if t in seen or "%" in t or budget["left"] <= 0:
            continue
        seen.add(t)
        budget["left"] -= 1
        try:
            ans = res.query(t, "TXT")
        except DnsFailure:
            continue                      # unknown: neither counted as void nor as an error
        txt = ans.records if ans.exists else []
        if not txt:
            out["voids"] += 1
        recs = spf_records(txt)
        if len(recs) != 1:
            out["permerrors"].append(f"{t}: {'no' if not recs else 'more than one'} SPF record")
            continue
        sub = count_spf_lookups(res, recs[0], seen, budget)
        out["lookups"] += sub["lookups"]
        out["errors"] += sub["errors"]
        out["permerrors"] += sub["permerrors"]
        out["voids"] += sub["voids"]
        out["ptr"] = out["ptr"] or sub["ptr"]
    return out


def check_spf(res, domain: str) -> tuple:
    txt = _soft(res, domain, "TXT")
    if txt is None:
        return {"record": None, "error": "lookup failed"}, []
    recs = spf_records(txt)
    if not recs:
        return {"record": None}, [finding("spf_missing")]
    if len(recs) > 1:
        return {"record": recs[0], "count": len(recs)}, [finding("spf_multiple")]
    rec = recs[0]
    spf = parse_spf(rec)
    c = count_spf_lookups(res, rec, {domain.lower()})
    data = {"record": rec, "lookups": c["lookups"], "voidLookups": c["voids"], "all": spf["all"],
            "redirect": spf["redirect"]}
    f = []
    if c["errors"]:
        f.append(finding("spf_syntax", "invalid term(s): " + ", ".join(c["errors"][:5])))
    if c["permerrors"]:
        f.append(finding("spf_include_permerror", "; ".join(c["permerrors"][:5])))
    if c["lookups"] > SPF_LOOKUP_LIMIT:
        f.append(finding("spf_too_many_lookups", f"{c['lookups']} lookups"))
    if c["voids"] > SPF_VOID_LIMIT:
        f.append(finding("spf_void_lookups", f"{c['voids']} void lookups"))
    if c["ptr"]:
        f.append(finding("spf_ptr"))
    if spf["all"] == "+":
        f.append(finding("spf_pass_all"))
    elif spf["all"] in (None, "?") and not spf["redirect"]:
        f.append(finding("spf_neutral_all"))
    return data, f


# ------------------------------------------------------------------ DMARC
def parse_tags(record: str) -> dict:
    tags = {}
    for part in record.split(";"):
        k, sep, v = part.partition("=")
        if sep:
            tags[k.strip().lower()] = v.strip()
    return tags


def _dmarc_records(txt):
    return [t for t in txt if t.replace(" ", "").lower().startswith("v=dmarc1")]


def check_dmarc(res, domain: str) -> tuple:
    txt = _soft(res, f"_dmarc.{domain}", "TXT")
    if txt is None:
        return {"record": None, "error": "lookup failed"}, []
    recs, source, org = _dmarc_records(txt), "domain", registered_domain(domain)
    if not recs and org != domain:              # RFC 7489 section 6.6.3: fall back to the organizational domain
        otxt = _soft(res, f"_dmarc.{org}", "TXT")
        if otxt is None:
            return {"record": None, "error": "lookup failed"}, []
        recs, source = _dmarc_records(otxt), f"organizational ({org})"
    if not recs:
        return {"record": None, "policy": None, "policySource": None}, [finding("dmarc_missing")]
    rec = recs[0]
    tags = parse_tags(rec)
    p = tags.get("p", "").lower()
    if len(recs) > 1 or p not in DMARC_STRENGTH:
        return {"record": rec, "policy": None, "policySource": source}, [finding("dmarc_invalid")]
    sp = tags.get("sp", "").lower() or None
    policy = (sp if sp in DMARC_STRENGTH else p) if source != "domain" else p
    try:
        pct = min(100, max(0, int(tags.get("pct", "100"))))
    except ValueError:
        pct = 100
    rua = [u.strip() for u in tags.get("rua", "").split(",") if u.strip().lower().startswith("mailto:")]
    data = {"record": rec, "policy": policy, "policySource": source, "subdomainPolicy": sp, "pct": pct, "rua": rua}
    f = []
    if policy == "none":
        f.append(finding("dmarc_policy_none"))
    if pct < 100 and policy != "none":
        f.append(finding("dmarc_pct_partial", f"pct={pct}"))
    if not rua:
        f.append(finding("dmarc_no_rua"))
    return data, f


# ------------------------------------------------------------------ DKIM, MTA-STS, TLS-RPT, BIMI
def _dkim_like(txt) -> str | None:
    """'key' | 'revoked' | None for a TXT list at <selector>._domainkey."""
    for t in txt or []:
        tags = parse_tags(t)
        if "p" in tags or t.lower().startswith("v=dkim1"):
            return "key" if tags.get("p") else "revoked"
    return None


def check_dkim(res, domain: str, extra_selectors=(), probe_label=None) -> tuple:
    probe = probe_label or "dhm-" + os.urandom(6).hex()
    wildcard = _dkim_like(_soft(res, f"{probe}._domainkey.{domain}", "TXT")) is not None
    found, revoked, failed = [], [], 0
    sels = list(dict.fromkeys(list(extra_selectors) + list(COMMON_DKIM_SELECTORS)))
    for sel in sels:
        txt = _soft(res, f"{sel}._domainkey.{domain}", "TXT")
        if txt is None:
            failed += 1
            continue
        kind = _dkim_like(txt)
        if kind:
            (found if kind == "key" else revoked).append(sel)
    data = {"selectorsFound": found, "selectorsRevoked": revoked, "selectorsChecked": len(sels),
            "wildcard": wildcard, "lookupErrors": failed}
    if wildcard:          # every name answers: found selectors prove nothing
        data["selectorsFound"] = None
        data["note"] = "A wildcard TXT record answers every selector name; DKIM presence cannot be read from DNS."
        return data, []
    if not found and failed:
        data["selectorsFound"] = None        # unknown, not absent
        return data, []
    return data, ([] if found else [finding("dkim_not_found")])


def parse_mta_sts_policy(text: str) -> dict:
    out = {"mx": []}
    for line in text.splitlines():
        k, sep, v = line.partition(":")
        if not sep:
            continue
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            out["mx"].append(v.lower())
        else:
            out[k] = v
    return out


def mx_covered(host: str, patterns: list) -> bool:
    host = host.lower().rstrip(".")
    for p in patterns:
        p = p.lower().rstrip(".")
        if p == host or (p.startswith("*.") and "." in host and host.split(".", 1)[1] == p[2:]):
            return True
    return False


def raw_get(fetcher, url: str, method: str = "GET", max_bytes: int = 64 * 1024, accept: str = "*/*",
            robots: bool = True):
    """One request, no redirects followed (a 3xx is returned as is). robots=False only for machine-readable
    well-known files (RFC 8615 MTA-STS policy) and RDAP, which are meant for programs, not crawlers."""
    _, ip = resolve_public(url, fetcher.resolver)
    if robots and not fetcher.allowed(url):
        raise UtilError("robots_disallowed", "robots.txt does not allow this request; skipped.")
    delay = fetcher._delay_for(url) if robots else fetcher.min_delay
    raw = fetcher._send(url, ip, max_bytes if method == "GET" else 0, accept, delay, _origin(url), method=method)
    if method == "HEAD" and raw.status in (400, 403, 405, 500, 501):
        raw = fetcher._send(url, ip, max_bytes, accept, delay, _origin(url))
    return raw


def check_mta_sts(res, fetcher, domain: str, mx_hosts=None) -> tuple:
    txt = _soft(res, f"_mta-sts.{domain}", "TXT")
    if txt is None:
        return {"record": None, "error": "lookup failed"}, []
    recs = [t for t in txt if t.replace(" ", "").lower().startswith("v=stsv1")]
    if not recs:
        return {"record": None}, [finding("mta_sts_missing")]
    data = {"record": recs[0], "mode": None}
    if not re.fullmatch(r"[A-Za-z0-9]{1,32}", parse_tags(recs[0]).get("id", "")):
        return data, [finding("mta_sts_broken", "the _mta-sts TXT record has no valid id= (1-32 letters/digits)")]
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    try:
        raw = raw_get(fetcher, url, accept="text/plain", robots=False)
        body = decode_body(raw, 64 * 1024)
    except UtilError as e:
        data["error"] = e.message
        return data, [finding("mta_sts_broken", e.code, network=e.code in NETWORK_CODES)]
    ctype = (raw.headers.get("content-type") or "").split(";")[0].strip().lower()
    if 300 <= raw.status < 400:
        return data, [finding("mta_sts_broken", f"HTTP {raw.status}: senders must not follow redirects (RFC 8461)")]
    if raw.status != 200:
        return data, [finding("mta_sts_broken", f"HTTP {raw.status}")]
    if ctype != "text/plain":
        return data, [finding("mta_sts_broken", f"Content-Type is {ctype or 'missing'}, must be text/plain")]
    pol = parse_mta_sts_policy(body.decode("utf-8", "replace"))
    data["mode"], data["mx"], data["maxAge"] = pol.get("mode"), pol["mx"], pol.get("max_age")
    if pol.get("version") != "STSv1" or pol.get("mode") not in ("enforce", "testing", "none") \
            or not (pol.get("max_age") or "").isdigit():
        return data, [finding("mta_sts_broken", "policy file is missing version, mode or max_age")]
    if pol["mode"] == "none":
        return data, [finding("mta_sts_mode_none")]
    uncovered = [h for h in (mx_hosts or []) if h and h != "." and not mx_covered(h, pol["mx"])]
    data["uncoveredMx"] = uncovered
    if uncovered:
        return data, [finding("mta_sts_mx_mismatch", ", ".join(uncovered[:5]))]
    return data, []


def check_tlsrpt(res, domain: str) -> tuple:
    txt = _soft(res, f"_smtp._tls.{domain}", "TXT")
    if txt is None:
        return {"record": None, "error": "lookup failed"}, []
    recs = [t for t in txt if t.replace(" ", "").lower().startswith("v=tlsrptv1")]
    if not recs:
        return {"record": None}, [finding("tlsrpt_missing")]
    rua = [u.strip() for u in parse_tags(recs[0]).get("rua", "").split(",")
           if u.strip().lower().startswith(("mailto:", "https:"))]
    return {"record": recs[0], "rua": rua}, ([] if rua else [finding("tlsrpt_invalid")])


def check_bimi(res, domain: str) -> tuple:
    txt = _soft(res, f"default._bimi.{domain}", "TXT")
    if txt is None:
        return {"record": None, "error": "lookup failed"}, []
    recs = [t for t in txt if t.replace(" ", "").lower().startswith("v=bimi1")]
    if not recs:
        return {"record": None}, [finding("bimi_missing")]
    tags = parse_tags(recs[0])
    return {"record": recs[0], "logo": tags.get("l") or None, "authority": tags.get("a") or None}, []


# ------------------------------------------------------------------ TLS
HOSTNAME_MISMATCH, CERT_EXPIRED = 62, 10
SERVER_REFUSED_LEGACY = ("ALERT_PROTOCOL_VERSION", "WRONG_VERSION_NUMBER", "UNSUPPORTED_PROTOCOL",
                         "ALERT_HANDSHAKE_FAILURE", "VERSION_TOO_LOW")


def legacy_client_capable() -> bool:
    """Can this Python/OpenSSL offer TLS 1.0/1.1 at all? If not, the legacy test result is unknown (null)."""
    if not (getattr(ssl, "HAS_TLSv1", False) or getattr(ssl, "HAS_TLSv1_1", False)):
        return False
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ssl.SSLError, ValueError, AttributeError):
        return False
    return True


def summarize_cert(cert: dict, now: datetime) -> dict:
    def name(seq):
        d = {k: v for rdn in seq or () for k, v in rdn}
        return d.get("organizationName") or d.get("commonName")
    to = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    return {"issuer": name(cert.get("issuer")), "validTo": to.isoformat(),
            "daysLeft": int((to - now).total_seconds() // 86400),
            "altNames": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20]}


def weak_cipher(protocol: str | None, cipher: str | None) -> bool:
    if not cipher or protocol == "TLSv1.3":
        return False
    c = cipher.upper()
    aead = any(x in c for x in ("GCM", "CHACHA20", "CCM"))
    pfs = c.startswith(("ECDHE", "DHE"))
    return not (aead and pfs)


def tls_handshake(host: str, ip: str, timeout: float, connect, legacy: bool = False) -> dict:
    """One handshake. legacy=True: TLS <= 1.1 only, no verification, to learn whether old versions are accepted."""
    if legacy:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        ctx.minimum_version, ctx.maximum_version = ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    else:
        ctx = ssl.create_default_context()
    with connect((ip, 443), timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            c = tls.cipher()
            return {"cert": tls.getpeercert() if not legacy else None, "protocol": tls.version(),
                    "cipher": c[0] if c else None}


def legacy_result(host, ip, timeout, connect, handshake, capable) -> bool | None:
    if not capable():
        return None
    try:
        handshake(host, ip, timeout, connect, legacy=True)
        return True
    except ssl.SSLError as e:
        text = f"{getattr(e, 'reason', '')} {e}".upper()
        return False if any(r in text for r in SERVER_REFUSED_LEGACY) else None
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
        return False                       # the server hung up on the old-version ClientHello
    except (OSError, ValueError):
        return None


def check_tls(host: str, ip_resolver, now: datetime, warn_days: int, check_legacy: bool, timeout: float = 10.0,
              connect=socket.create_connection, handshake=tls_handshake, legacy_capable=legacy_client_capable) -> tuple:
    kw = {"resolver": ip_resolver} if ip_resolver else {}
    try:
        _, ip = resolve_public(f"https://{host}/", **kw)
    except UtilError as e:
        return ({"valid": None, "error": e.message},
                [finding("tls_unreachable", network=True)] if e.code != "blocked_address" else [])
    data = {"valid": False, "issuer": None, "validTo": None, "daysLeft": None, "protocol": None, "cipher": None,
            "legacyProtocolsAccepted": None, "error": None}
    f = []
    try:
        hs = handshake(host, ip, timeout, connect)
        data.update(summarize_cert(hs["cert"], now), valid=True, protocol=hs["protocol"], cipher=hs["cipher"])
        if data["daysLeft"] < 0:
            f.append(finding("tls_expired"))
        elif data["daysLeft"] < warn_days:
            f.append(finding("tls_expires_soon", f"{data['daysLeft']} days left"))
        if weak_cipher(hs["protocol"], hs["cipher"]):
            f.append(finding("tls_weak_cipher", hs["cipher"]))
    except ssl.SSLCertVerificationError as e:
        data["error"] = f"certificate verify failed: {e.verify_message}"
        code = getattr(e, "verify_code", None)
        f.append(finding("tls_hostname_mismatch" if code == HOSTNAME_MISMATCH else
                         "tls_expired" if code == CERT_EXPIRED else "tls_invalid_chain"))
    except (ssl.SSLError, OSError, ValueError, KeyError) as e:
        data["valid"] = None                # unknown: could not complete a handshake
        data["error"] = f"TLS connection failed ({type(e).__name__})"
        return data, [finding("tls_unreachable", network=True)]
    if check_legacy:
        data["legacyProtocolsAccepted"] = legacy_result(host, ip, timeout, connect, handshake, legacy_capable)
        if data["legacyProtocolsAccepted"]:
            f.append(finding("tls_legacy_protocol"))
    return data, f


# ------------------------------------------------------------------ HTTP
MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*\"?\s*(\d+)\s*\"?\s*(?:;|$)", re.I)


def parse_hsts(value: str | None) -> dict | None:
    if not value:
        return None
    m = MAX_AGE_RE.search(value)
    age = int(m.group(1)) if m else None
    parts = [p.strip().lower() for p in value.split(";") if p.strip()]
    sub, pre = "includesubdomains" in parts, "preload" in parts
    return {"maxAge": age, "includeSubDomains": sub, "preload": pre,
            "headerOk": bool(age is not None and age >= HSTS_PRELOAD_MAX_AGE and sub and pre)}


def check_http(fetcher, domain: str) -> tuple:
    data = {"httpRedirectsToHttps": None, "httpsFinalUrl": None, "httpsStatus": None, "headers": None, "hsts": None,
            "hstsApex": None, "preloadReady": None, "error": None}
    f = []
    plain = secure = None
    try:
        plain = fetcher.follow(f"http://{domain}/", method="HEAD", max_hops=10, max_bytes=0, head_fallback=True)
    except UtilError as e:
        data["httpError"] = e.code
    try:
        secure = fetcher.follow(f"https://{domain}/", method="HEAD", max_hops=10, max_bytes=0, head_fallback=True)
    except UtilError as e:
        data["error"] = e.code
    if plain is None and secure is None:
        if "robots_disallowed" in (data.get("httpError"), data["error"]):
            data["skipped"] = "robots.txt disallows this check"
            return data, []
        return data, [finding("http_unreachable", network=True)]
    same_host_upgrade = False
    if plain is not None and plain.final is not None:
        data["httpRedirectsToHttps"] = plain.final_url.startswith("https://")
        first = plain.hops[0].location if plain.hops else None
        same_host_upgrade = bool(first) and first.rstrip("/").lower() in (f"https://{domain}", f"https://{domain}:443")
        if not data["httpRedirectsToHttps"]:
            f.append(finding("no_https_redirect"))
    if secure is None or secure.final is None or not secure.final_url.startswith("https://"):
        return data, f
    h = {k.lower(): v for k, v in secure.final.headers.items()}
    data["httpsFinalUrl"], data["httpsStatus"] = secure.final_url, secure.final.status
    names = ("strict-transport-security", "content-security-policy", "content-security-policy-report-only",
             "x-content-type-options", "x-frame-options", "referrer-policy")
    data["headers"] = {n: h.get(n) for n in names}
    data["hsts"] = parse_hsts(h.get("strict-transport-security"))   # from the final https page
    # hstspreload.org rules: the apex https response itself (even when it redirects) must carry the header, and
    # http://<apex> must first redirect to https://<apex> (same host)
    if len(secure.hops) <= 1:
        apex = data["hsts"]
    else:
        try:
            raw = raw_get(fetcher, f"https://{domain}/", method="HEAD")
            apex = parse_hsts({k.lower(): v for k, v in raw.headers.items()}.get("strict-transport-security"))
        except UtilError:
            apex = "unknown"
    if apex != "unknown":
        data["hstsApex"] = apex
        data["preloadReady"] = bool(apex and apex["headerOk"] and same_host_upgrade)
    if data["hsts"] is None or not data["hsts"]["maxAge"]:
        f.append(finding("hsts_missing"))
    elif data["hsts"]["maxAge"] < HSTS_MIN_AGE:
        f.append(finding("hsts_short", f"max-age={data['hsts']['maxAge']}"))
    csp = h.get("content-security-policy") or ""
    if not csp:
        f.append(finding("csp_missing"))
    if (h.get("x-content-type-options") or "").strip().lower() != "nosniff":
        f.append(finding("xcto_missing"))
    if not h.get("x-frame-options") and "frame-ancestors" not in csp.lower():
        f.append(finding("frame_options_missing"))
    if not h.get("referrer-policy"):
        f.append(finding("referrer_policy_missing"))
    return data, f


# ------------------------------------------------------------------ RDAP (registration expiry only)
IANA_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"


def load_bootstrap(fetcher, cache: dict) -> dict:
    """IANA RDAP bootstrap, fetched once per run ({} when unavailable). Robots-exempt: a machine-readable registry."""
    if "data" not in cache:
        try:
            raw = raw_get(fetcher, IANA_BOOTSTRAP, max_bytes=2 * 1024 * 1024, accept="application/json", robots=False)
            cache["data"] = json.loads(decode_body(raw, 2 * 1024 * 1024)) if raw.status == 200 else {}
        except (UtilError, ValueError):
            cache["data"] = {}
    return cache["data"]


def bootstrap_tlds(bootstrap: dict) -> set:
    return {t.lower() for entry in bootstrap.get("services", []) if entry for t in entry[0]}


def rdap_base(bootstrap: dict, domain: str) -> str | None:
    labels = domain.lower().split(".")
    for i in range(len(labels)):
        suffix = ".".join(labels[i:])
        for entry in bootstrap.get("services", []):
            if len(entry) >= 2 and suffix in [t.lower() for t in entry[0]]:
                urls = [u for u in entry[1] if u.startswith("https://")]
                return urls[0] if urls else None
    return None


def extract_rdap(obj: dict) -> dict:
    """Only registration dates and status. Entities (registrant, contacts, vCards) are never read or stored."""
    ev = {e.get("eventAction"): e.get("eventDate") for e in obj.get("events", []) if isinstance(e, dict)}
    return {"expires": ev.get("expiration"), "registered": ev.get("registration"),
            "status": [s for s in obj.get("status", []) if isinstance(s, str)][:10]}


def check_rdap(fetcher, domain: str, bootstrap_cache: dict, now: datetime, warn_days: int) -> tuple:
    boot = load_bootstrap(fetcher, bootstrap_cache)
    if not boot:
        return {"expires": None, "error": "RDAP bootstrap unavailable"}, [finding("domain_expiry_unknown")]
    base = rdap_base(boot, domain)
    if not base:
        return {"expires": None, "error": "no RDAP service for this TLD"}, [finding("domain_expiry_unknown")]
    name, obj = registered_domain(domain), None
    try:
        raw = raw_get(fetcher, base.rstrip("/") + "/domain/" + name, max_bytes=512 * 1024,
                      accept="application/rdap+json", robots=False)
        if raw.status == 200:
            obj = json.loads(decode_body(raw, 512 * 1024))
    except (UtilError, ValueError):
        obj = None
    if not isinstance(obj, dict):
        return {"expires": None, "error": "RDAP lookup failed"}, [finding("domain_expiry_unknown")]
    data = extract_rdap(obj)
    data["daysLeft"] = None
    if not data["expires"]:
        return data, [finding("domain_expiry_unknown")]
    try:
        exp = datetime.fromisoformat(data["expires"].replace("Z", "+00:00"))
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        data["daysLeft"] = int((exp - now).total_seconds() // 86400)
    except ValueError:
        return data, [finding("domain_expiry_unknown")]
    return data, ([finding("domain_expires_soon", f"{data['daysLeft']} days left")]
                  if data["daysLeft"] < warn_days else [])
