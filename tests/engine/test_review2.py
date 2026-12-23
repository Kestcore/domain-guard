"""One test (or more) per fix from review 2 (2026-10-14); each fails on the code before the fix. Offline only."""
import copy
import socket
import ssl
import struct
import threading
import unittest
from datetime import datetime, timedelta, timezone

from domainguard.engine import checks, dnswire, monitor
from domainguard.runner import DEFAULT_CFG, check_domain
from domainguard.engine.scoring import CATALOGUE
from tests.engine.domainfakes import (GOOD_ZONE, FakeResolver, good_routes, handshake_factory, probes)
from tests.engine.fakes import FakeNet, fetcher, ok
from tests.engine.test_checks import build_answer
from domainguard.engine.netkit.errors import UtilError
from domainguard.engine.netkit.http import RawResponse

NOW = datetime(2026, 10, 13, tzinfo=timezone.utc)




def cfg(**kw):
    c = dict(DEFAULT_CFG)
    c.update(kw)
    return c


def codes(r):
    return sorted(f["code"] for f in r["findings"])


def run(p, domain="ex.com", **c):
    return check_domain(p, domain, cfg(**c), NOW, {})


def sub_zone(sub="shop.ex.com", base=GOOD_ZONE):
    """A zone where `sub` has its own NS/A answers but no _dmarc/CAA of its own."""
    z = copy.deepcopy(base)
    for k in list(z):
        if k[0] == "ex.com" and k[1] in ("NS", "A", "AAAA", "MX", "TXT"):
            z[(sub, k[1])] = z[k]
    return z


def sub_routes(sub):
    r = good_routes(sub)
    r.update({k: v for k, v in good_routes().items() if "rdap" in k or "iana" in k})
    return r


class Fix1Dnssec(unittest.TestCase):
    def test_non_validating_resolver_gives_null_and_no_finding(self):
        r = run(probes(validating=False, ad=()))
        self.assertIsNone(r["dns"]["dnssec"]["validated"])
        self.assertNotIn("dnssec_not_validated", codes(r))
        self.assertEqual(r["score"], 100)

    def test_not_validated_is_info_only(self):
        r = run(probes(ad=()))
        self.assertIn("dnssec_not_validated", codes(r))
        self.assertEqual(CATALOGUE["dnssec_not_validated"][0], "info")
        self.assertEqual(r["score"], 100)

    def test_control_name_asked_once(self):
        asked = []

        def t(server, packet, timeout, tcp=False):
            qid = struct.unpack(">H", packet[:2])[0]
            name = "isc.org" if b"\x03isc\x03org" in packet else "ex.com"
            asked.append(name)
            return build_answer(qid, name, "A", [bytes(4)], ad=(name == "isc.org"))
        r = dnswire.Resolver(servers=["192.0.2.1"], transport=t)
        self.assertTrue(r.validates())
        self.assertTrue(r.validates())
        self.assertEqual(asked.count("isc.org"), 1)


class Fix2DmarcOrgDomain(unittest.TestCase):
    def test_subdomain_uses_org_sp_then_p(self):
        z = sub_zone()
        r = run(probes(zone=z, routes=sub_routes("shop.ex.com")), "shop.ex.com")
        self.assertEqual(r["email"]["dmarc"]["policySource"], "organizational (ex.com)")
        self.assertEqual(r["email"]["dmarc"]["policy"], "reject")
        self.assertNotIn("dmarc_missing", codes(r))
        z[("_dmarc.ex.com", "TXT")] = ["v=DMARC1; p=reject; sp=none; rua=mailto:a@ex.com"]
        r = run(probes(zone=z, routes=sub_routes("shop.ex.com")), "shop.ex.com")
        self.assertEqual(r["email"]["dmarc"]["policy"], "none")

    def test_registered_domain_suffixes(self):
        self.assertEqual(checks.registered_domain("a.b.ex.co.uk"), "ex.co.uk")
        self.assertEqual(checks.registered_domain("a.ex.com"), "ex.com")
        self.assertEqual(checks.registered_domain("ex.com"), "ex.com")


class Fix3MonitorUnknowns(unittest.TestCase):
    def test_dkim_lookup_failure_is_unknown(self):
        p = probes(fail={f"{s}._domainkey.ex.com" for s in checks.COMMON_DKIM_SELECTORS})
        r = run(p)
        self.assertIsNone(r["email"]["dkim"]["selectorsFound"])
        self.assertNotIn("dkim_not_found", codes(r))
        prev = monitor.snapshot(run(probes()))
        cur = monitor.snapshot(r, prev)
        self.assertNotIn("dkim", {c["field"] for c in monitor.diff(prev, cur)})

    def test_dmarc_lookup_failure_not_resolved_or_weakened(self):
        z = copy.deepcopy(GOOD_ZONE)
        z[("_dmarc.ex.com", "TXT")] = ["v=DMARC1; p=none; rua=mailto:a@ex.com"]
        prev = monitor.snapshot(run(probes(zone=z)))
        cur = monitor.snapshot(run(probes(zone=z, fail={"_dmarc.ex.com"})), prev)
        self.assertIn("dmarc_policy_none", cur["findings"])          # carried forward
        self.assertEqual(monitor.diff(prev, cur), [])

    def test_network_problem_needs_two_runs(self):
        prev = monitor.snapshot(run(probes()))
        bad = run(probes(hs=handshake_factory(error=ConnectionRefusedError())))
        s1 = monitor.snapshot(bad, prev)
        self.assertEqual(s1["pending"], ["tls_unreachable"])
        d1 = monitor.diff(prev, s1)
        self.assertNotIn("new_problem", {c["kind"] for c in d1})
        self.assertNotIn("resolved", {c["kind"] for c in d1})
        s2 = monitor.snapshot(bad, s1)
        self.assertIn(("new_problem", "tls_unreachable"), {(c["kind"], c["field"]) for c in monitor.diff(s1, s2)})

    def test_record_problem_alerts_on_first_run(self):
        prev = monitor.snapshot(run(probes()))
        z = copy.deepcopy(GOOD_ZONE)
        z[("ex.com", "TXT")] = ["v=spf1 +all"]
        cur = monitor.snapshot(run(probes(zone=z)), prev)
        self.assertIn("spf_pass_all", {c["field"] for c in monitor.diff(prev, cur) if c["kind"] == "new_problem"})


class Fix4And5Spf(unittest.TestCase):
    def test_unknown_modifier_ignored_duplicate_redirect_flagged(self):
        self.assertEqual(checks.parse_spf("v=spf1 mx foo=bar -all")["errors"], [])
        self.assertEqual(checks.parse_spf("v=spf1 redirect=a.com redirect=b.com")["errors"], ["redirect=b.com"])
        self.assertEqual(checks.parse_spf("v=spf1 exp=a.com exp=b.com -all")["errors"], ["exp=b.com"])

    def test_include_permerror_voids_ptr(self):
        z = {("a.net", "TXT"): ["hello"], ("b.net", "TXT"): ["v=spf1 -all", "v=spf1 mx -all"]}
        c = checks.count_spf_lookups(FakeResolver(z), "v=spf1 include:a.net include:b.net ptr -all")
        self.assertEqual(len(c["permerrors"]), 2)
        self.assertTrue(c["ptr"])
        c = checks.count_spf_lookups(FakeResolver({}, nx={"x.net"}),
                                     "v=spf1 include:x.net include:y.net include:z.net -all")
        self.assertEqual(c["voids"], 3)
        zz = copy.deepcopy(GOOD_ZONE)
        zz[("ex.com", "TXT")] = ["v=spf1 include:v1.net include:v2.net include:v3.net ptr -all"]
        got = codes(run(probes(zone=zz)))
        for code in ("spf_include_permerror", "spf_void_lookups", "spf_ptr"):
            self.assertIn(code, got)

    def test_two_voids_ok(self):
        c = checks.count_spf_lookups(FakeResolver({}), "v=spf1 include:y.net include:z.net -all")
        self.assertEqual(c["voids"], 2)


class Fix6MtaSts(unittest.TestCase):
    POL = "https://mta-sts.ex.com/.well-known/mta-sts.txt"

    def with_policy(self, resp, zone=None):
        r = good_routes()
        r[self.POL] = resp
        return run(probes(zone=zone, routes=r))

    def test_redirect_is_broken(self):
        r = self.with_policy(RawResponse(301, {"location": "https://ex.com/p.txt"}))
        self.assertIn("mta_sts_broken", codes(r))

    def test_robots_does_not_block_policy(self):
        r = good_routes()
        r["https://mta-sts.ex.com/robots.txt"] = ok("User-agent: *\nDisallow: /", "text/plain")
        self.assertNotIn("mta_sts_broken", codes(run(probes(routes=r))))

    def test_content_type_id_mode_and_mx(self):
        self.assertIn("mta_sts_broken", codes(self.with_policy(
            ok("version: STSv1\nmode: enforce\nmx: *.mail.net\nmax_age: 86400\n", "text/html"))))
        z = copy.deepcopy(GOOD_ZONE)
        z[("_mta-sts.ex.com", "TXT")] = ["v=STSv1;"]
        self.assertIn("mta_sts_broken", codes(run(probes(zone=z))))
        r = self.with_policy(ok("version: STSv1\nmode: none\nmax_age: 86400\n", "text/plain"))
        self.assertIn("mta_sts_mode_none", codes(r))
        self.assertEqual(r["email"]["mtaSts"]["mode"], "none")
        r = self.with_policy(ok("version: STSv1\nmode: enforce\nmx: mx1.mail.net\nmax_age: 86400\n", "text/plain"))
        self.assertIn("mta_sts_mx_mismatch", codes(r))
        self.assertEqual(r["email"]["mtaSts"]["uncoveredMx"], ["mx2.mail.net"])

    def test_mx_pattern_rules(self):
        self.assertTrue(checks.mx_covered("mx1.mail.net", ["*.mail.net"]))
        self.assertFalse(checks.mx_covered("a.b.mail.net", ["*.mail.net"]))
        self.assertFalse(checks.mx_covered("mail.net", ["*.mail.net"]))


class Fix7Deadlines(unittest.TestCase):
    def test_domain_budget_and_fail_fast(self):
        now = [0.0]
        calls = []

        def slow(server, packet, timeout, tcp=False):
            calls.append(timeout)
            now[0] += timeout
            raise TimeoutError()
        r = dnswire.Resolver(servers=["192.0.2.1"], transport=slow, timeout=4, clock=lambda: now[0],
                             doh_factory=lambda h: slow)
        r.answered = 1                      # not the first query of the run: no DoH fallback
        r.start_domain(100)
        for name in ("a.com", "b.com"):
            with self.assertRaises(dnswire.DnsFailure):
                r.query(name, "A")
        n = len(calls)
        with self.assertRaisesRegex(dnswire.DnsFailure, "two consecutive"):
            r.query("c.com", "A")
        self.assertEqual(len(calls), n)
        r.start_domain(5)                   # new domain: counter reset, 5 s budget
        with self.assertRaises(dnswire.DnsFailure):
            r.query("d.com", "A")
        self.assertLessEqual(sum(calls[n:]), 5.0 + 1e-9)



class Fix10LegacyTls(unittest.TestCase):
    def legacy(self, capable=True, exc=None, ok_=False):
        def hs(host, ip, timeout, connect, legacy=False):
            if not legacy:
                return {"cert": __import__("tests.engine.domainfakes", fromlist=["cert"]).cert(60), "protocol": "TLSv1.3",
                        "cipher": "TLS_AES_128_GCM_SHA256"}
            if ok_:
                return {"cert": None, "protocol": "TLSv1", "cipher": "AES128-SHA"}
            raise exc
        data, _ = checks.check_tls("ex.com", lambda h: ["93.184.216.34"], NOW, 21, True, handshake=hs,
                                   legacy_capable=lambda: capable)
        return data["legacyProtocolsAccepted"]

    def test_null_when_client_cannot_test(self):
        self.assertIsNone(self.legacy(capable=False, ok_=True))

    def test_refused_vs_ambiguous(self):
        e = ssl.SSLError(1, "[SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version")
        self.assertIs(self.legacy(exc=e), False)
        self.assertIsNone(self.legacy(exc=ssl.SSLError(1, "[SSL: NO_PROTOCOLS_AVAILABLE] no protocols available")))
        self.assertIs(self.legacy(exc=ConnectionResetError()), False)
        self.assertIs(self.legacy(ok_=True), True)


class Fix11DnsWire(unittest.TestCase):
    def test_question_must_match(self):
        msg = build_answer(9, "evil.com", "A", [bytes(4)])
        with self.assertRaisesRegex(ValueError, "question"):
            dnswire.parse_response(msg, 9, "A", "ex.com")
        msg = build_answer(9, "ex.com", "AAAA", [])
        with self.assertRaisesRegex(ValueError, "question"):
            dnswire.parse_response(msg, 9, "A", "ex.com")
        dnswire.parse_response(build_answer(9, "EX.com", "A", [bytes(4)]), 9, "A", "ex.com")

    def test_reserved_label_types_rejected(self):
        msg = bytearray(build_answer(9, "ex.com", "A", [bytes(4)]))
        msg[12] = 0x42                      # first question label length byte -> 0x40 label type
        with self.assertRaisesRegex(ValueError, "reserved"):
            dnswire.parse_response(bytes(msg), 9, "A")

    def test_udp_waits_past_wrong_id(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]

        def serve():
            data, addr = srv.recvfrom(4096)
            qid = struct.unpack(">H", data[:2])[0]
            srv.sendto(build_answer((qid + 1) % 65536, "ex.com", "A", [bytes([6, 6, 6, 6])]), addr)
            srv.sendto(build_answer(qid, "ex.com", "A", [bytes([1, 2, 3, 4])]), addr)
        th = threading.Thread(target=serve)
        th.start()
        try:
            pkt = dnswire.build_query("ex.com", "A", 4242)
            raw = dnswire.udp_tcp_transport("127.0.0.1", pkt, 2.0, port=port)
            self.assertEqual(dnswire.parse_response(raw, 4242, "A", "ex.com")[0].records, ["1.2.3.4"])
        finally:
            th.join(3)
            srv.close()


class Fix12Hsts(unittest.TestCase):
    def test_tolerant_max_age(self):
        self.assertEqual(checks.parse_hsts('max-age="31536000"; includeSubDomains')["maxAge"], 31536000)
        self.assertEqual(checks.parse_hsts("MAX-AGE = 600 ;preload")["maxAge"], 600)
        self.assertIsNone(checks.parse_hsts("max-age=abc")["maxAge"])

    def test_preload_needs_apex_header_and_same_host_upgrade(self):
        h = {"strict-transport-security": "max-age=63072000; includeSubDomains; preload"}
        r = good_routes()
        r["https://ex.com/"] = RawResponse(301, {"location": "https://www.ex.com/"})
        r["https://www.ex.com/robots.txt"] = ok("", status=404)
        r["https://www.ex.com/"] = RawResponse(200, dict(h, **{"content-type": "text/html"}))
        res = run(probes(routes=r))
        self.assertTrue(res["http"]["hsts"]["headerOk"])
        self.assertFalse(res["http"]["preloadReady"])        # apex redirect carries no HSTS
        r = good_routes(headers=h)
        r["http://ex.com/"] = RawResponse(301, {"location": "https://www.ex.com/"})
        r["https://www.ex.com/robots.txt"] = ok("", status=404)
        r["https://www.ex.com/"] = RawResponse(200, {"content-type": "text/html"})
        self.assertFalse(run(probes(routes=r))["http"]["preloadReady"])   # http -> other host first


class Fix13Caa(unittest.TestCase):
    def test_climbs_to_registered_domain(self):
        z = sub_zone()
        r = run(probes(zone=z, routes=sub_routes("shop.ex.com")), "shop.ex.com")
        self.assertEqual(r["dns"]["caaSource"], "ex.com")
        self.assertNotIn("dns_no_caa", codes(r))


class Fix14TagValidation(unittest.TestCase):
    def test_tlsrpt_rua_and_dmarc_mailto_and_pct(self):
        z = copy.deepcopy(GOOD_ZONE)
        z[("_smtp._tls.ex.com", "TXT")] = ["v=TLSRPTv1;"]
        z[("_dmarc.ex.com", "TXT")] = ["v=DMARC1; p=reject; pct=150; rua=https://x.example/r"]
        r = run(probes(zone=z))
        self.assertIn("tlsrpt_invalid", codes(r))
        self.assertIn("dmarc_no_rua", codes(r))
        self.assertEqual(r["email"]["dmarc"]["pct"], 100)
        z[("_dmarc.ex.com", "TXT")] = ["v=DMARC1; p=reject; pct=-5; rua=mailto:a@ex.com"]
        self.assertEqual(run(probes(zone=z))["email"]["dmarc"]["pct"], 0)


class Fix16Dkim(unittest.TestCase):
    def test_low_severity_and_wording(self):
        self.assertEqual(CATALOGUE["dkim_not_found"][0], "low")
        self.assertIn("common selectors", CATALOGUE["dkim_not_found"][2])

    def test_wildcard_detected(self):
        z = copy.deepcopy(GOOD_ZONE)
        del z[("google._domainkey.ex.com", "TXT")]
        z[("*._domainkey.ex.com", "TXT")] = ["v=DKIM1; p=MIIB"]
        r = run(probes(zone=z))
        self.assertTrue(r["email"]["dkim"]["wildcard"])
        self.assertIsNone(r["email"]["dkim"]["selectorsFound"])
        self.assertNotIn("dkim_not_found", codes(r))


class DohFallback(unittest.TestCase):
    def test_first_query_failure_switches_to_doh(self):
        def dead(server, packet, timeout, tcp=False):
            raise OSError("port 53 blocked")
        used = []

        def doh_factory(host):
            def t(server, packet, timeout, tcp=False):
                used.append((host, server))
                return build_answer(struct.unpack(">H", packet[:2])[0], "ex.com", "A", [bytes([1, 1, 1, 1])])
            return t
        r = dnswire.Resolver(servers=["192.0.2.1"], transport=dead, doh_factory=doh_factory)
        self.assertEqual(r.query("ex.com", "A").records, ["1.1.1.1"])
        self.assertEqual(r.transport_name, "doh-cloudflare-fallback")
        self.assertEqual(used[0], ("cloudflare-dns.com", "1.1.1.1"))

    def test_no_fallback_after_success_or_on_servfail(self):
        def servfail(server, packet, timeout, tcp=False):
            return build_answer(struct.unpack(">H", packet[:2])[0], "ex.com", "A", [], rcode=2)
        r = dnswire.Resolver(servers=["192.0.2.1"], transport=servfail, doh_factory=lambda h: 1 / 0)
        with self.assertRaises(dnswire.DnsFailure):
            r.query("ex.com", "A")
        self.assertEqual(r.transport_name, "direct")


    def test_doh_transport_wire(self):
        seen = {}

        class Resp:
            def __init__(self, status, ctype, body):
                self.status, self._c, self._b = status, ctype, body

            def getheader(self, k):
                return self._c

            def read(self, n):
                return self._b

        def conn_factory(resp):
            class C:
                def __init__(self, host, ip, timeout):
                    seen.update(host=host, ip=ip)

                def request(self, method, path, body=None, headers=None):
                    seen.update(method=method, path=path, headers=headers, body=body)

                def getresponse(self):
                    return resp

                def close(self):
                    pass
            return C
        t = dnswire.doh_transport("cloudflare-dns.com", conn_factory(Resp(200, "application/dns-message", b"abc")))
        self.assertEqual(t("1.1.1.1", b"q", 3), b"abc")
        self.assertEqual((seen["host"], seen["ip"], seen["method"], seen["path"]),
                         ("cloudflare-dns.com", "1.1.1.1", "POST", "/dns-query"))
        self.assertEqual(seen["headers"]["Content-Type"], "application/dns-message")
        for bad in (Resp(200, "text/html", b"x"), Resp(403, "application/dns-message", b"x")):
            with self.assertRaises(OSError):
                dnswire.doh_transport("h", conn_factory(bad))("1.1.1.1", b"q", 3)

