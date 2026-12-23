import copy
import struct
import unittest
from datetime import datetime, timezone

from domainguard.engine import checks, dnswire
from domainguard.runner import DEFAULT_CFG, Probes, check_domain, norm_domain
from domainguard.engine.scoring import CATALOGUE, fix_list, grade, score, finding
from tests.engine.domainfakes import (GOOD_ZONE, FakeResolver, good_routes, handshake_factory, probes, verify_error)
from tests.engine.fakes import FakeNet, fetcher, ok
from domainguard.engine.netkit.errors import UtilError
from domainguard.engine.netkit.http import RawResponse

NOW = datetime(2026, 10, 13, tzinfo=timezone.utc)




def cfg(**kw):
    c = dict(DEFAULT_CFG)
    c.update(kw)
    return c


def codes(findings):
    return sorted(f["code"] for f in findings)


def zone(**changes):
    z = copy.deepcopy(GOOD_ZONE)
    for k, v in changes.items():
        name, rtype = k.rsplit("__", 1)
        name = name.replace("_D_", ".").replace("_U_", "_")
        if v is None:
            z.pop((name, rtype), None)
        else:
            z[(name, rtype)] = v
    return z


class TestGoodDomain(unittest.TestCase):
    def test_perfect_domain_scores_100(self):
        r = check_domain(probes(), "ex.com", cfg(), NOW, {})
        self.assertEqual(codes(r["findings"]), [], r["findings"])
        self.assertEqual((r["score"], r["grade"]), (100, "A"))
        self.assertEqual(r["fixes"], [])
        self.assertEqual(r["dns"]["mx"], ["10 mx1.mail.net", "20 mx2.mail.net"])
        self.assertEqual(r["dns"]["dnssec"], {"dsPresent": True, "validated": True, "resolverValidates": True})
        self.assertEqual(r["email"]["spf"]["lookups"], 2)
        self.assertEqual(r["email"]["dmarc"]["policy"], "reject")
        self.assertEqual(r["email"]["dkim"]["selectorsFound"], ["google"])
        self.assertEqual(r["email"]["mtaSts"]["mode"], "enforce")
        self.assertTrue(r["http"]["preloadReady"])
        self.assertTrue(r["http"]["httpRedirectsToHttps"])
        self.assertEqual(r["tls"]["issuer"], "Let's Encrypt")
        self.assertEqual(r["registration"]["expires"], "2027-08-13T04:00:00Z")

    def test_rdap_never_keeps_personal_data(self):
        r = check_domain(probes(), "ex.com", cfg(), NOW, {})
        self.assertNotIn("Jane", repr(r))
        self.assertNotIn("private.example", repr(r))
        self.assertEqual(set(r["registration"]), {"expires", "registered", "status", "daysLeft"})

    def test_only_own_domain_hosts_contacted_over_http(self):
        p = probes()
        check_domain(p, "ex.com", cfg(), NOW, {})
        hosts = {u.split("/")[2] for u in p.net.urls()}
        self.assertEqual(hosts, {"ex.com", "mta-sts.ex.com", "data.iana.org", "rdap.example-registry.net"})
        self.assertEqual([c[0] for c in p.tls_handshake.calls], ["ex.com"])


class TestFindings(unittest.TestCase):
    def run_zone(self, z, **kw):
        return codes(check_domain(probes(zone=z, **kw), "ex.com", cfg(), NOW, {})["findings"])

    def test_spf_cases(self):
        self.assertIn("spf_missing", self.run_zone(zone(ex_D_com__TXT=["hello"])))
        self.assertIn("spf_multiple", self.run_zone(zone(ex_D_com__TXT=["v=spf1 -all", "v=spf1 mx -all"])))
        self.assertIn("spf_pass_all", self.run_zone(zone(ex_D_com__TXT=["v=spf1 mx +all"])))
        self.assertIn("spf_pass_all", self.run_zone(zone(ex_D_com__TXT=["v=spf1 mx all"])))
        self.assertIn("spf_neutral_all", self.run_zone(zone(ex_D_com__TXT=["v=spf1 mx"])))
        self.assertIn("spf_neutral_all", self.run_zone(zone(ex_D_com__TXT=["v=spf1 mx ?all"])))
        self.assertNotIn("spf_neutral_all", self.run_zone(zone(ex_D_com__TXT=["v=spf1 redirect=_spf.mail.net"])))
        self.assertIn("spf_syntax", self.run_zone(zone(ex_D_com__TXT=["v=spf1 ipv4:1.2.3.4 -all"])))
        self.assertIn("spf_syntax", self.run_zone(zone(ex_D_com__TXT=["v=spf1 include: -all"])))
        self.assertNotIn("spf_missing", self.run_zone(zone(ex_D_com__TXT=["v=spf1 -all"])))

    def test_spf_lookup_count_limit_is_ten(self):
        res = FakeResolver({})
        ten = "v=spf1 " + " ".join(f"a:h{i}.ex.com" for i in range(10)) + " -all"
        eleven = "v=spf1 " + " ".join(f"a:h{i}.ex.com" for i in range(11)) + " -all"
        self.assertEqual(checks.count_spf_lookups(res, ten)["lookups"], 10)
        self.assertNotIn("spf_too_many_lookups", self.run_zone(zone(ex_D_com__TXT=[ten])))
        self.assertIn("spf_too_many_lookups", self.run_zone(zone(ex_D_com__TXT=[eleven])))

    def test_spf_counts_nested_includes_redirect_and_survives_loops(self):
        z = {("a.net", "TXT"): ["v=spf1 include:b.net mx a ptr exists:x.net -all"],
             ("b.net", "TXT"): ["v=spf1 include:a.net redirect=c.net"],
             ("c.net", "TXT"): ["v=spf1 ip4:1.2.3.4 -all"]}
        n = checks.count_spf_lookups(FakeResolver(z), "v=spf1 include:a.net ip4:1.1.1.1 -all")["lookups"]
        # include:a.net(1) + a.net: include,mx,a,ptr,exists(5) + b.net: include:a.net(1, not re-expanded), redirect(1)
        self.assertEqual(n, 8)

    def test_dmarc_cases(self):
        self.assertIn("dmarc_missing", self.run_zone(zone(_U_dmarc_D_ex_D_com__TXT=None)))
        self.assertIn("dmarc_invalid", self.run_zone(zone(_U_dmarc_D_ex_D_com__TXT=["v=DMARC1; p=maybe"])))
        got = self.run_zone(zone(_U_dmarc_D_ex_D_com__TXT=["v=DMARC1; p=none"]))
        self.assertIn("dmarc_policy_none", got)
        self.assertIn("dmarc_no_rua", got)
        self.assertNotIn("dmarc_pct_partial", got)
        got = self.run_zone(zone(_U_dmarc_D_ex_D_com__TXT=["v=DMARC1; p=quarantine; pct=50; rua=mailto:a@ex.com"]))
        self.assertEqual([c for c in got if c.startswith("dmarc")], ["dmarc_pct_partial"])

    def test_dkim_user_selector(self):
        z = zone(google_D__U_domainkey_D_ex_D_com__TXT=None)
        self.assertIn("dkim_not_found", self.run_zone(z))
        z[("custom2026._domainkey.ex.com", "TXT")] = ["v=DKIM1; p=MIIB"]
        p = probes(zone=z)
        r = check_domain(p, "ex.com", cfg(dkimSelectors=["custom2026"]), NOW, {})
        self.assertEqual(r["email"]["dkim"]["selectorsFound"], ["custom2026"])
        z[("custom2026._domainkey.ex.com", "TXT")] = ["v=DKIM1; p="]
        r = check_domain(probes(zone=z), "ex.com", cfg(dkimSelectors=["custom2026"]), NOW, {})
        self.assertEqual(r["email"]["dkim"]["selectorsRevoked"], ["custom2026"])
        self.assertIn("dkim_not_found", codes(r["findings"]))

    def test_mta_sts_tlsrpt_bimi(self):
        z = zone(_U_smtp_D__U_tls_D_ex_D_com__TXT=None, default_D__U_bimi_D_ex_D_com__TXT=None)
        del z[("_mta-sts.ex.com", "TXT")]
        got = self.run_zone(z)
        for c in ("mta_sts_missing", "tlsrpt_missing", "bimi_missing"):
            self.assertIn(c, got)
        routes = good_routes()
        routes["https://mta-sts.ex.com/.well-known/mta-sts.txt"] = ok("nothing", status=404)
        self.assertIn("mta_sts_broken", self.run_zone(GOOD_ZONE, routes=routes))
        routes["https://mta-sts.ex.com/.well-known/mta-sts.txt"] = ok("version: STSv1\nmode: sometimes\n", "text/plain")
        self.assertIn("mta_sts_broken", self.run_zone(GOOD_ZONE, routes=routes))

    def test_dns_cases(self):
        got = self.run_zone(zone(ex_D_com__A=None, ex_D_com__AAAA=None))
        self.assertIn("dns_no_address", got)
        self.assertNotIn("tls_unreachable", got)   # no address: TLS/HTTP not attempted
        self.assertIn("dns_single_ns", self.run_zone(zone(ex_D_com__NS=["ns1.dns.net"])))
        self.assertIn("dns_no_caa", self.run_zone(zone(ex_D_com__CAA=None)))
        self.assertIn("dnssec_missing", self.run_zone(zone(ex_D_com__DS=None)))
        self.assertIn("dnssec_not_validated", self.run_zone(GOOD_ZONE, ad=()))
        self.assertIn("mx_missing", self.run_zone(zone(ex_D_com__MX=None)))

    def test_nxdomain_and_resolver_failure_raise(self):
        with self.assertRaises(UtilError):
            check_domain(probes(nx={"ex.com"}), "ex.com", cfg(), NOW, {})
        with self.assertRaises(dnswire.DnsFailure):
            check_domain(probes(fail={"ex.com"}), "ex.com", cfg(), NOW, {})

    def test_failed_sub_lookup_is_unknown_not_a_finding(self):
        r = check_domain(probes(fail={"_dmarc.ex.com"}), "ex.com", cfg(), NOW, {})
        self.assertNotIn("dmarc_missing", codes(r["findings"]))
        self.assertEqual(r["email"]["dmarc"]["error"], "lookup failed")


class TestTlsAndHttp(unittest.TestCase):
    def one(self, hs=None, routes=None, **c):
        return check_domain(probes(hs=hs, routes=routes), "ex.com", cfg(**c), NOW, {})

    def test_tls_cases(self):
        self.assertIn("tls_expires_soon", codes(self.one(handshake_factory(days_left=10))["findings"]))
        self.assertNotIn("tls_expires_soon", codes(self.one(handshake_factory(days_left=22))["findings"]))
        self.assertIn("tls_expires_soon", codes(self.one(handshake_factory(days_left=40), certWarnDays=45)["findings"]))
        self.assertIn("tls_expired", codes(self.one(handshake_factory(days_left=-2))["findings"]))
        self.assertIn("tls_hostname_mismatch", codes(self.one(handshake_factory(error=verify_error(62, "Hostname mismatch")))["findings"]))
        self.assertIn("tls_expired", codes(self.one(handshake_factory(error=verify_error(10, "certificate has expired")))["findings"]))
        self.assertIn("tls_invalid_chain", codes(self.one(handshake_factory(error=verify_error(20, "unable to get local issuer")))["findings"]))
        self.assertIn("tls_unreachable", codes(self.one(handshake_factory(error=ConnectionRefusedError()))["findings"]))
        r = self.one(handshake_factory(protocol="TLSv1.2", cipher="AES128-SHA"))
        self.assertIn("tls_weak_cipher", codes(r["findings"]))
        self.assertNotIn("tls_weak_cipher", codes(self.one(handshake_factory(protocol="TLSv1.2", cipher="ECDHE-RSA-AES128-GCM-SHA256"))["findings"]))

    def test_legacy_tls_only_when_asked(self):
        hs = handshake_factory(legacy_ok=True)
        self.assertNotIn("tls_legacy_protocol", codes(self.one(hs)["findings"]))
        self.assertEqual([c[2] for c in hs.calls], [False])
        r = self.one(handshake_factory(legacy_ok=True), checkLegacyTls=True)
        self.assertIn("tls_legacy_protocol", codes(r["findings"]))
        self.assertFalse(self.one(handshake_factory(), checkLegacyTls=True)["tls"]["legacyProtocolsAccepted"])

    def test_tls_refuses_private_addresses(self):
        p = probes()
        p.ip_resolver = lambda host: ["10.0.0.5"]
        r = check_domain(p, "ex.com", cfg(), NOW, {})
        self.assertEqual(p.tls_handshake.calls, [])
        self.assertIn("non-public", r["tls"]["error"])

    def test_http_private_address_never_contacted(self):
        net = FakeNet(good_routes())
        p = Probes(resolver=FakeResolver(GOOD_ZONE), fetcher=fetcher(net, resolver=lambda h: ["127.0.0.1"]),
                   tls_handshake=handshake_factory(), ip_resolver=lambda h: ["93.184.216.34"])
        check_domain(p, "ex.com", cfg(), NOW, {})
        self.assertEqual(net.urls(), [])

    def test_headers_missing(self):
        routes = good_routes(headers={})
        got = codes(self.one(routes=routes)["findings"])
        for c in ("hsts_missing", "csp_missing", "xcto_missing", "frame_options_missing", "referrer_policy_missing"):
            self.assertIn(c, got)
        routes = good_routes(headers={"strict-transport-security": "max-age=600", "x-frame-options": "DENY"})
        got = codes(self.one(routes=routes)["findings"])
        self.assertIn("hsts_short", got)
        self.assertNotIn("frame_options_missing", got)

    def test_frame_ancestors_counts_as_frame_protection(self):
        h = {"content-security-policy": "frame-ancestors 'none'"}
        self.assertNotIn("frame_options_missing", codes(self.one(routes=good_routes(headers=h))["findings"]))

    def test_no_https_redirect(self):
        routes = good_routes()
        routes["http://ex.com/"] = RawResponse(200, {"content-type": "text/html"})
        self.assertIn("no_https_redirect", codes(self.one(routes=routes)["findings"]))

    def test_hsts_parse(self):
        self.assertEqual(checks.parse_hsts("max-age=31536000; includeSubDomains; preload")["headerOk"], True)
        self.assertEqual(checks.parse_hsts("max-age=31535999; includeSubDomains; preload")["headerOk"], False)
        self.assertEqual(checks.parse_hsts("max-age=31536000; preload")["headerOk"], False)
        self.assertIsNone(checks.parse_hsts(None))

    def test_domain_expiry(self):
        rdap = {"events": [{"eventAction": "expiration", "eventDate": "2026-10-20T00:00:00Z"}]}
        r = self.one(routes=good_routes(rdap=rdap))
        self.assertEqual(r["registration"]["daysLeft"], 7)
        self.assertIn("domain_expires_soon", codes(r["findings"]))
        r = self.one(routes=good_routes(rdap={"events": []}))
        self.assertIn("domain_expiry_unknown", codes(r["findings"]))

    def test_rdap_bootstrap_https_only_and_subdomain_fallback(self):
        boot = {"services": [[["com"], ["http://insecure/", "https://r.example/"]]]}
        self.assertEqual(checks.rdap_base(boot, "a.ex.com"), "https://r.example/")
        self.assertIsNone(checks.rdap_base(boot, "ex.org"))
        routes = good_routes()
        routes["https://rdap.example-registry.net/rdap/domain/shop.ex.com"] = ok("", status=404)
        routes["https://rdap.example-registry.net/rdap/domain/ex.com"] = ok(
            '{"events":[{"eventAction":"expiration","eventDate":"2030-01-01T00:00:00Z"}]}', "application/rdap+json")
        data, f = checks.check_rdap(fetcher(FakeNet(routes)), "shop.ex.com", {}, NOW, 30)
        self.assertEqual(data["expires"], "2030-01-01T00:00:00Z")


class TestScoring(unittest.TestCase):
    def test_points_per_severity(self):
        self.assertEqual(score([]), 100)
        self.assertEqual(score([finding("spf_pass_all")]), 70)
        self.assertEqual(score([finding("spf_missing")]), 88)
        self.assertEqual(score([finding("dmarc_policy_none")]), 95)
        self.assertEqual(score([finding("csp_missing")]), 98)
        self.assertEqual(score([finding("bimi_missing")]), 100)
        self.assertEqual(score([finding(c) for c in ("tls_expired", "spf_pass_all", "domain_expires_soon", "spf_missing")]), 0)

    def test_grades(self):
        self.assertEqual([grade(x) for x in (100, 90, 89, 80, 79, 65, 64, 50, 49, 0)],
                         ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"])

    def test_fix_list_order_and_info_excluded(self):
        fl = fix_list([finding("csp_missing"), finding("bimi_missing"), finding("dmarc_missing"),
                       finding("tls_expired"), finding("no_https_redirect"), finding("domain_expires_soon")])
        self.assertEqual([f["code"] for f in fl],
                         ["domain_expires_soon", "tls_expired", "dmarc_missing", "no_https_redirect", "csp_missing"])
        self.assertEqual([f["priority"] for f in fl], [1, 2, 3, 4, 5])
        self.assertTrue(all(f["why"] and f["fix"] for f in fl))

    def test_catalogue_complete(self):
        for code, (sev, cat, title, why, fix) in CATALOGUE.items():
            self.assertIn(sev, ("critical", "high", "medium", "low", "info"), code)
            self.assertTrue(title and why and fix, code)
        import re
        from pathlib import Path
        src = Path(checks.__file__).read_text() + (Path(checks.__file__).parent.parent / "runner.py").read_text()
        for code in re.findall(r'finding\("([a-z_]+)"', src):
            self.assertIn(code, CATALOGUE)


class TestInput(unittest.TestCase):
    def test_domain_normalisation(self):
        self.assertEqual(norm_domain(" HTTPS://Ex.com/path?q=1 "), "ex.com")
        self.assertEqual(norm_domain("ex.com."), "ex.com")
        self.assertEqual(norm_domain("bücher.de"), "xn--bcher-kva.de")
        for bad in ("localhost", "10.0.0.1", "ex.com:8080", "user@ex.com", "-x.com", "", None, "a..b.com"):
            self.assertIsNone(norm_domain(bad), bad)



# ------------------------------------------------------------------ DNS wire format
def build_answer(qid, name, rtype, rdatas, rcode=0, ad=False, tc=False, pad_cname=False):
    flags = 0x8180 | rcode | (0x20 if ad else 0) | (0x200 if tc else 0)
    q = dnswire.encode_name(name) + struct.pack(">HH", dnswire.TYPES[rtype], 1)
    body, count = b"", 0
    if pad_cname:   # a CNAME record first (compressed name pointer to the question)
        target = dnswire.encode_name("alias.ex.net")
        body += b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(target)) + target
        count += 1
    for rd in rdatas:
        body += b"\xc0\x0c" + struct.pack(">HHIH", dnswire.TYPES[rtype], 1, 60, len(rd)) + rd
        count += 1
    return struct.pack(">HHHHHH", qid, flags, 1, count, 0, 0) + q + body


class TestDnsWire(unittest.TestCase):
    def test_query_shape(self):
        q = dnswire.build_query("Ex.com", "MX", 0x1234)
        self.assertEqual(q[:4], b"\x12\x34\x01\x20")
        self.assertIn(b"\x02ex\x03com\x00\x00\x0f\x00\x01", q.lower())

    def test_parse_types(self):
        mx = struct.pack(">H", 10) + dnswire.encode_name("mx.ex.com")
        ans, tc = dnswire.parse_response(build_answer(7, "ex.com", "MX", [mx], ad=True), 7, "MX")
        self.assertEqual((ans.rcode, ans.records, ans.ad, tc), ("NOERROR", [(10, "mx.ex.com")], True, False))
        txt = b"\x05v=spf" + b"\x05 -all"
        ans, _ = dnswire.parse_response(build_answer(7, "ex.com", "TXT", [txt], pad_cname=True), 7, "TXT")
        self.assertEqual(ans.records, ["v=spf -all"])
        caa = b"\x00\x05issue" + b"letsencrypt.org"
        ans, _ = dnswire.parse_response(build_answer(7, "ex.com", "CAA", [caa]), 7, "CAA")
        self.assertEqual(ans.records, [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}])
        ans, _ = dnswire.parse_response(build_answer(7, "ex.com", "A", [bytes([93, 184, 216, 34])]), 7, "A")
        self.assertEqual(ans.records, ["93.184.216.34"])
        ans, _ = dnswire.parse_response(build_answer(7, "nope.com", "A", [], rcode=3), 7, "A")
        self.assertEqual(ans.rcode, "NXDOMAIN")

    def test_rejects_garbage_and_wrong_id(self):
        good = build_answer(7, "ex.com", "A", [bytes(4)])
        with self.assertRaises(ValueError):
            dnswire.parse_response(good, 8, "A")
        for bad in (b"", good[:20], good[:-2], b"\x00\x07\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c"):
            with self.assertRaises((ValueError, struct.error)):
                dnswire.parse_response(bad, 7, "A")

    def test_resolver_retries_tcp_on_truncation_and_caches(self):
        calls = []

        def transport(server, packet, timeout, tcp=False):
            calls.append((server, tcp, timeout))
            qid = struct.unpack(">H", packet[:2])[0]
            return build_answer(qid, "ex.com", "A", [bytes([1, 2, 3, 4])], tc=not tcp)
        r = dnswire.Resolver(servers=["192.0.2.53"], transport=transport, timeout=3)
        self.assertEqual(r.query("ex.com", "A").records, ["1.2.3.4"])
        self.assertEqual([c[1] for c in calls], [False, True])
        r.query("EX.com.", "A")
        self.assertEqual(len(calls), 2)

    def test_resolver_failures(self):
        def servfail(server, packet, timeout, tcp=False):
            return build_answer(struct.unpack(">H", packet[:2])[0], "ex.com", "A", [], rcode=2)

        def timeout(server, packet, timeout, tcp=False):
            raise TimeoutError()
        for t, n in ((servfail, 2), (timeout, 4)):   # a timeout on the first query also tries the DoH fallback
            r = dnswire.Resolver(servers=["192.0.2.53", "192.0.2.54"], transport=t, tries=2, doh_factory=lambda h: servfail)
            with self.assertRaises(dnswire.DnsFailure):
                r.query("ex.com", "A")
            self.assertEqual(r.queries, n)
        r = dnswire.Resolver(servers=["192.0.2.53"], transport=timeout, max_queries=1, tries=5, doh_factory=lambda h: timeout)
        with self.assertRaises(dnswire.DnsFailure):
            r.query("ex.com", "A")
        with self.assertRaisesRegex(dnswire.DnsFailure, "limit"):
            r.query("other.com", "A")

    def test_system_resolvers(self):
        self.assertEqual(dnswire.system_resolvers("/nonexistent/resolv.conf"), list(dnswire.FALLBACK_RESOLVERS))
