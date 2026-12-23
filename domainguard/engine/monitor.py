"""Monitor mode: a compact snapshot per domain, the diff against the previous snapshot, and a capped history.
Stored in a NAMED key-value store (it outlives runs: named stores are kept until deleted, unnamed ones expire)."""
from __future__ import annotations

import re

from .checks import DMARC_STRENGTH
from .scoring import CATALOGUE, SEVERITY_ORDER

HISTORY_MAX = 200
SNAPSHOT_VERSION = 1
SPF_ALL_STRENGTH = {"+": 0, "?": 1, None: 1, "~": 2, "-": 3}
WATCHED_HEADERS = ("strict-transport-security", "content-security-policy", "x-content-type-options",
                   "x-frame-options", "referrer-policy")


def store_key(prefix: str, domain: str) -> str:
    """Apify record keys allow a-zA-Z0-9!-_.'() and up to 256 characters; domains fit after the prefix."""
    return f"{prefix}-" + re.sub(r"[^a-zA-Z0-9\-_.]", "_", domain)[:200]


AREA_PREFIXES = (("spf_", "spf"), ("dmarc_", "dmarc"), ("dkim_", "dkim"), ("mta_sts_", "mtaSts"),
                 ("tlsrpt_", "tlsRpt"), ("bimi_", "bimi"), ("tls_", "tls"), ("hsts_", "http"), ("csp_", "http"),
                 ("xcto_", "http"), ("frame_", "http"), ("referrer_", "http"), ("no_https", "http"), ("http_", "http"),
                 ("dns", "dns"), ("mx_", "dns"), ("domain_", "registration"))


def area(code: str) -> str:
    for prefix, a in AREA_PREFIXES:
        if code.startswith(prefix):
            return a
    return "other"


def unknown_areas(result: dict) -> list:
    """Sub-checks whose answer is unknown this run (lookup failed, no connection): their previous findings are carried
    forward and their values are not compared, so a network blip never shows as 'resolved' or 'changed'."""
    out = set()
    e = result.get("email") or {}
    for key in ("spf", "dmarc", "mtaSts", "tlsRpt", "bimi"):
        sec = e.get(key) or {}
        if sec.get("error") == "lookup failed" or (key == "mtaSts" and any(
                f.get("network") for f in result["findings"] if f["code"].startswith("mta_sts_"))):
            out.add(key)
    dk = e.get("dkim") or {}
    if dk and dk.get("selectorsFound") is None and not dk.get("wildcard"):
        out.add("dkim")
    t = result.get("tls")
    if t is not None and t.get("valid") is None:
        out.add("tls")
    h = result.get("http")
    if h is not None and h.get("headers") is None:
        out.add("http")
    d = result.get("dns") or {}
    if any(d.get(k) is None for k in ("a", "aaaa", "mx", "caa")):
        out.add("dns")
    return sorted(out)


def snapshot(result: dict, prev: dict | None = None) -> dict:
    d = result.get("dns") or {}
    t = result.get("tls") or {}
    e = result.get("email") or {}
    h = result.get("http") or {}
    r = result.get("registration") or {}
    headers = h.get("headers")
    unknown = unknown_areas(result)
    codes = {f["code"] for f in result["findings"]}
    net = {f["code"] for f in result["findings"] if f.get("network") and f["severity"] in ("critical", "high")}
    pending = []
    if prev:
        prevf, prevp = set(prev.get("findings") or []), set(prev.get("pending") or [])
        confirmed = net & (prevf | prevp)          # seen on the previous run too: real, alert now
        pending = sorted(net - confirmed)          # first sighting: wait one more run
        carried = {c for c in prevf if area(c) in unknown and c not in net}
        codes = (codes - net) | confirmed | carried
    tls_known = t.get("valid") is not None
    return {
        "v": SNAPSHOT_VERSION, "checkedAt": result["checkedAt"], "score": result["score"], "grade": result["grade"],
        "findings": sorted(codes), "pending": pending, "unknown": unknown,
        "a": d.get("a"), "aaaa": d.get("aaaa"), "mx": d.get("mx"), "ns": d.get("ns"), "caa": d.get("caa"),
        "dnssecDs": (d.get("dnssec") or {}).get("dsPresent"),
        "tlsIssuer": t.get("issuer") if tls_known else None, "tlsValidTo": t.get("validTo") if tls_known else None,
        "tlsValid": t.get("valid"),
        "spf": (e.get("spf") or {}).get("record") if "spf" not in unknown else None,
        "spfAll": (e.get("spf") or {}).get("all"), "spfLookups": (e.get("spf") or {}).get("lookups"),
        "dmarcPolicy": (e.get("dmarc") or {}).get("policy") if "dmarc" not in unknown else None,
        "dmarcPct": (e.get("dmarc") or {}).get("pct"), "dmarcRua": (e.get("dmarc") or {}).get("rua"),
        "dkim": (e.get("dkim") or {}).get("selectorsFound"), "mtaStsMode": (e.get("mtaSts") or {}).get("mode"),
        "httpsRedirect": h.get("httpRedirectsToHttps"),
        "headers": sorted(n for n in WATCHED_HEADERS if headers.get(n)) if headers is not None else None,
        "domainExpires": r.get("expires"),
    }


def _change(kind, field, before, after, severity, message):
    return {"kind": kind, "field": field, "before": before, "after": after, "severity": severity, "message": message}


def diff(prev: dict | None, cur: dict) -> list:
    """Changes between two snapshots, most severe first. None prev = first run (no changes, baseline only)."""
    if not prev:
        return []
    out = []
    pf, cf = set(prev.get("findings") or []), set(cur["findings"])
    for code in sorted(cf - pf):
        sev, _, title, _, _ = CATALOGUE[code]
        out.append(_change("new_problem", code, None, code, sev, title))
    for code in sorted(pf - cf):
        if code in CATALOGUE:
            out.append(_change("resolved", code, code, None, "info", "Fixed: " + CATALOGUE[code][2]))
    for field, sev, label in (("mx", "high", "Mail servers (MX) changed"), ("ns", "high", "Name servers changed"),
                              ("a", "medium", "IPv4 addresses changed"), ("aaaa", "medium", "IPv6 addresses changed"),
                              ("caa", "medium", "CAA records changed"), ("dkim", "medium", "DKIM selectors changed"),
                              ("spf", "low", "SPF record changed")):
        if prev.get(field) is not None and cur.get(field) is not None and prev.get(field) != cur.get(field):
            out.append(_change("changed", field, prev.get(field), cur.get(field), sev, label))
    pp, cp = prev.get("dmarcPolicy"), cur.get("dmarcPolicy")
    dmarc_unknown = "dmarc" in (cur.get("unknown") or [])
    if pp in DMARC_STRENGTH and not dmarc_unknown and (cp not in DMARC_STRENGTH or DMARC_STRENGTH[cp] < DMARC_STRENGTH[pp]):
        out.append(_change("weakened", "dmarcPolicy", pp, cp, "high", f"DMARC policy weakened from {pp} to {cp or 'nothing'}"))
    elif pp in DMARC_STRENGTH and cp in DMARC_STRENGTH and DMARC_STRENGTH[cp] > DMARC_STRENGTH[pp]:
        out.append(_change("strengthened", "dmarcPolicy", pp, cp, "info", f"DMARC policy strengthened to {cp}"))
    if isinstance(prev.get("dmarcPct"), int) and isinstance(cur.get("dmarcPct"), int) and cur["dmarcPct"] < prev["dmarcPct"]:
        out.append(_change("weakened", "dmarcPct", prev["dmarcPct"], cur["dmarcPct"], "medium", "DMARC pct lowered"))
    if prev.get("spf") and cur.get("spf") and SPF_ALL_STRENGTH.get(cur.get("spfAll"), 1) < SPF_ALL_STRENGTH.get(prev.get("spfAll"), 1):
        out.append(_change("weakened", "spfAll", prev.get("spfAll"), cur.get("spfAll"), "high", "SPF 'all' qualifier weakened"))
    if prev.get("dnssecDs") and cur.get("dnssecDs") is False:
        out.append(_change("weakened", "dnssecDs", True, False, "high", "DNSSEC DS record removed"))
    lost = sorted(set(prev.get("headers") or []) - set(cur.get("headers") or []))
    if lost and prev.get("headers") is not None and cur.get("headers") is not None:
        out.append(_change("weakened", "headers", prev.get("headers"), cur.get("headers"), "medium",
                           "Security header(s) removed: " + ", ".join(lost)))
    if prev.get("tlsIssuer") and cur.get("tlsIssuer") and prev["tlsIssuer"] != cur["tlsIssuer"]:
        out.append(_change("changed", "tlsIssuer", prev["tlsIssuer"], cur["tlsIssuer"], "low", "Certificate issuer changed"))
    if prev.get("tlsValidTo") and cur.get("tlsValidTo") and cur["tlsValidTo"] > prev["tlsValidTo"]:
        out.append(_change("renewed", "tlsValidTo", prev["tlsValidTo"], cur["tlsValidTo"], "info", "Certificate renewed"))
    if prev.get("domainExpires") and cur.get("domainExpires") and cur["domainExpires"] > prev["domainExpires"]:
        out.append(_change("renewed", "domainExpires", prev["domainExpires"], cur["domainExpires"], "info", "Domain renewed"))
    if isinstance(prev.get("score"), int) and not cur.get("pending") and not cur.get("unknown") \
            and prev["score"] - cur["score"] >= 5:
        out.append(_change("score_drop", "score", prev["score"], cur["score"], "medium",
                           f"Score dropped from {prev['score']} to {cur['score']}"))
    return sorted(out, key=lambda c: SEVERITY_ORDER.index(c["severity"]))


def alert_level(changes: list) -> str:
    """'none' | 'info' | 'warning' | 'critical': lets an integration filter rows without parsing the changes."""
    sevs = {c["severity"] for c in changes}
    if "critical" in sevs or "high" in sevs:
        return "critical"
    if "medium" in sevs or "low" in sevs:
        return "warning"
    return "info" if changes else "none"


def append_history(history, cur: dict) -> list:
    hist = list(history) if isinstance(history, list) else []
    hist.append({"checkedAt": cur["checkedAt"], "score": cur["score"], "grade": cur["grade"], "findings": cur["findings"]})
    return hist[-HISTORY_MAX:]
