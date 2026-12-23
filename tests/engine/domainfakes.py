"""Offline fakes specific to this Actor: DNS zone, TLS handshake, RDAP, a key-value-store-capable SDK."""
from __future__ import annotations

import copy
import json
import ssl
from pathlib import Path

from domainguard.engine.dnswire import Answer, DnsFailure
from domainguard.runner import Probes
from tests.engine.fakes import FakeNet, fetcher, ok
from domainguard.engine.netkit.http import RawResponse

FIX = Path(__file__).parent / "fixtures"
BOOTSTRAP = json.loads((FIX / "rdap-bootstrap.json").read_text())
RDAP_GOOD = json.loads((FIX / "rdap-domain.json").read_text())

GOOD_ZONE = {
    ("ex.com", "NS"): ["ns1.dns.net", "ns2.dns.net"],
    ("ex.com", "A"): ["93.184.216.34"],
    ("ex.com", "AAAA"): ["2606:2800:220:1::1"],
    ("ex.com", "MX"): [(10, "mx1.mail.net"), (20, "mx2.mail.net")],
    ("ex.com", "CAA"): [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}],
    ("ex.com", "DS"): [{"keyTag": 1, "algorithm": 13, "digestType": 2}],
    ("ex.com", "TXT"): ["v=spf1 include:_spf.mail.net ip4:192.0.2.0/24 -all", "google-site-verification=x"],
    ("_spf.mail.net", "TXT"): ["v=spf1 ip4:198.51.100.0/24 include:_s2.mail.net -all"],
    ("_s2.mail.net", "TXT"): ["v=spf1 ip6:2001:db8::/32 ~all"],
    ("_dmarc.ex.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@ex.com"],
    ("google._domainkey.ex.com", "TXT"): ["v=DKIM1; k=rsa; p=MIIBIjANBg"],
    ("_mta-sts.ex.com", "TXT"): ["v=STSv1; id=20260101"],
    ("_smtp._tls.ex.com", "TXT"): ["v=TLSRPTv1; rua=mailto:t@ex.com"],
    ("default._bimi.ex.com", "TXT"): ["v=BIMI1; l=https://ex.com/logo.svg"],
}
AD_NAMES = {"ex.com"}

GOOD_HEADERS = {"strict-transport-security": "max-age=63072000; includeSubDomains; preload",
                "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
                "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin"}


class FakeResolver:
    """zone: {(name, type): records}; names in `nx` give NXDOMAIN; `fail` names raise DnsFailure."""

    def __init__(self, zone, nx=(), fail=(), ad=AD_NAMES, validating=True):
        self.zone, self.nx, self.fail, self.ad = zone, set(nx), set(fail), set(ad)
        self.validating = validating
        self.queries = 0
        self.asked = []
        self.transport_name = "fake"
        self.budgets = []

    def validates(self):
        return self.validating

    def start_domain(self, budget):
        self.budgets.append(budget)

    def query(self, name, rtype):
        self.queries += 1
        self.asked.append((name, rtype))
        if name in self.fail:
            raise DnsFailure("DNS lookup failed: resolver answered SERVFAIL.")
        if name in self.nx:
            return Answer("NXDOMAIN", [])
        recs = self.zone.get((name, rtype))
        if recs is None and "." in name:      # wildcard support: ("*.<parent>", type)
            recs = self.zone.get(("*." + name.split(".", 1)[1], rtype))
        return Answer("NOERROR", list(recs or []), name in self.ad and bool(self.zone.get((name, "DS"))))


def cert(days_left=60, issuer="Let's Encrypt", now_ts=None):
    import time
    from datetime import datetime, timezone
    from domainguard import __version__  # noqa: F401
    base = now_ts if now_ts is not None else datetime(2026, 10, 13, tzinfo=timezone.utc).timestamp()
    na = time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(base + days_left * 86400 + 3600))
    return {"notAfter": na, "notBefore": "Jan  1 00:00:00 2026 GMT", "issuer": ((("organizationName", issuer),),),
            "subjectAltName": (("DNS", "ex.com"), ("DNS", "www.ex.com"))}


def handshake_factory(days_left=60, error=None, legacy_ok=False, protocol="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256",
                      issuer="Let's Encrypt"):
    calls = []

    def hs(host, ip, timeout, connect, legacy=False):
        calls.append((host, ip, legacy))
        if legacy:
            if legacy_ok:
                return {"cert": None, "protocol": "TLSv1", "cipher": "AES128-SHA"}
            raise ssl.SSLError("no protocols")
        if error is not None:
            raise error
        return {"cert": cert(days_left, issuer), "protocol": protocol, "cipher": cipher}
    hs.calls = calls
    return hs


def verify_error(code, msg):
    e = ssl.SSLCertVerificationError(msg)
    e.verify_code, e.verify_message = code, msg
    return e


def good_routes(domain="ex.com", headers=None, rdap=None):
    h = GOOD_HEADERS if headers is None else headers
    return {
        f"http://{domain}/robots.txt": ok("", status=404),
        f"https://{domain}/robots.txt": ok("", status=404),
        f"http://{domain}/": RawResponse(301, {"location": f"https://{domain}/"}),
        f"https://{domain}/": RawResponse(200, dict(h, **{"content-type": "text/html"})),
        f"https://mta-sts.{domain}/robots.txt": ok("", status=404),
        f"https://mta-sts.{domain}/.well-known/mta-sts.txt":
            ok("version: STSv1\nmode: enforce\nmx: mx1.mail.net\nmx: *.mail.net\nmax_age: 604800\n", "text/plain"),
        "https://data.iana.org/robots.txt": ok("", status=404),
        "https://data.iana.org/rdap/dns.json": ok(json.dumps(BOOTSTRAP), "application/json"),
        "https://rdap.example-registry.net/robots.txt": ok("", status=404),
        f"https://rdap.example-registry.net/rdap/domain/{domain}": ok(json.dumps(rdap or RDAP_GOOD), "application/rdap+json"),
    }


def probes(zone=None, routes=None, hs=None, **rkw):
    net = FakeNet(routes if routes is not None else good_routes())
    p = Probes(resolver=FakeResolver(copy.deepcopy(zone if zone is not None else GOOD_ZONE), **rkw),
               fetcher=fetcher(net), tls_handshake=hs or handshake_factory(),
               ip_resolver=lambda host: ["93.184.216.34"])
    p.net = net
    return p


