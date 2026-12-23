import copy
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from domainguard import alerts, config, service
from domainguard.alerts import Senders, SmtpConfig, deliver, https_post_json
from domainguard.engine.monitor import diff, snapshot
from domainguard.engine.netkit.errors import UtilError
from domainguard.importer import parse_import
from domainguard.report import render_html
from domainguard.scheduler import AlreadyRunning, lock, run_once
from domainguard.store import Store
from tests.engine.domainfakes import GOOD_ZONE, good_routes, probes

NOW = datetime(2026, 10, 13, tzinfo=timezone.utc)


def setup_store(domains=("ex.com",)):
    s = Store(":memory:")
    wid = s.add_workspace("Acme", "Acme Agency")
    s.add_domains(wid, list(domains))
    return s, wid


class Importer(unittest.TestCase):
    def test_text(self):
        r = parse_import("# clients\nExample.COM\nhttps://www.shop.example.org/path\n\nnot a domain\nexample.com\nfoo.local\n")
        self.assertEqual(r["domains"], ["example.com", "www.shop.example.org"])
        self.assertEqual([i for i, _ in r["invalid"]], [5, 7])

    def test_csv_with_header_and_selectors(self):
        r = parse_import("client,domain,dkim_selectors\nA,acme.com,google;s1\nB,beta.io,\nC,,\n")
        self.assertEqual(r["domains"], ["acme.com", "beta.io"])
        self.assertEqual(r["selectors"], {"acme.com": ["google", "s1"]})
        self.assertEqual(len(r["invalid"]), 0)

    def test_csv_semicolon_no_header_bom(self):
        r = parse_import("﻿acme.com;x\nbeta.io;y\n")
        self.assertEqual(r["domains"], ["acme.com", "beta.io"])

    def test_workspace_limit(self):
        s = Store(":memory:")
        wid = s.add_workspace("Free", max_domains=3)
        res = s.add_domains(wid, ["a.com", "b.com", "c.com", "d.com", "a.com"])
        self.assertEqual((res["added"], res["over_limit"], res["existing"]), (["a.com", "b.com", "c.com"], ["d.com"], ["a.com"]))


class Monitoring(unittest.TestCase):
    def test_first_run_is_baseline_then_change_detected(self):
        s, wid = setup_store()
        r1 = service.run_pass(s, probes(), now=NOW)
        self.assertEqual(r1[0]["status"], "ok")
        self.assertEqual(r1[0]["changes"], [])
        self.assertEqual(s.pending_alerts(), [])
        z = copy.deepcopy(GOOD_ZONE)
        z[("_dmarc.ex.com", "TXT")] = ["v=DMARC1; p=none; rua=mailto:d@ex.com"]
        z[("ex.com", "MX")] = [(10, "mx.other.net")]
        r2 = service.run_pass(s, probes(zone=z), now=NOW + timedelta(days=1))
        kinds = {(c["kind"], c["field"]) for c in r2[0]["changes"]}
        self.assertIn(("weakened", "dmarcPolicy"), kinds)
        self.assertIn(("changed", "mx"), kinds)
        self.assertEqual(r2[0]["level"], "critical")
        pend = s.pending_alerts()
        self.assertEqual(len(pend), 1)
        payload = json.loads(pend[0]["payload"])
        self.assertEqual(payload["domains"][0]["domain"], "ex.com")
        self.assertEqual(len(s.changes(wid=wid)), len(r2[0]["changes"]))
        r3 = service.run_pass(s, probes(zone=z), now=NOW + timedelta(days=2))
        self.assertEqual(r3[0]["changes"], [])          # stable again: no repeat alert
        self.assertEqual(len(s.pending_alerts()), 1)

    def test_change_detected_across_a_failed_check(self):
        s, _ = setup_store()
        service.run_pass(s, probes(), now=NOW)
        service.run_pass(s, probes(nx={"ex.com"}), now=NOW + timedelta(days=1))
        z = copy.deepcopy(GOOD_ZONE)
        z[("ex.com", "MX")] = [(10, "mx.other.net")]
        r = service.run_pass(s, probes(zone=z), now=NOW + timedelta(days=2))
        self.assertIn(("changed", "mx"), {(c["kind"], c["field"]) for c in r[0]["changes"]})

    def test_warning_level_change_is_queued(self):
        s, _ = setup_store()
        service.run_pass(s, probes(), now=NOW)
        z = copy.deepcopy(GOOD_ZONE)
        z[("ex.com", "TXT")] = ["v=spf1 include:_spf.mail.net ip4:192.0.2.0/25 -all"]
        r = service.run_pass(s, probes(zone=z), now=NOW + timedelta(days=1))
        self.assertEqual(r[0]["level"], "warning")
        self.assertEqual([p["level"] for p in s.pending_alerts()], ["warning"])

    def test_dns_blip_not_reported_as_fixed_or_changed(self):
        s, _ = setup_store()
        service.run_pass(s, probes(), now=NOW)
        r = service.run_pass(s, probes(fail={"_dmarc.ex.com"}), now=NOW + timedelta(days=1))
        self.assertEqual([c for c in r[0]["changes"] if c["field"] in ("dmarcPolicy", "dmarc_missing")], [])

    def test_check_failed_needs_two_runs_and_fires_once(self):
        s, _ = setup_store(("gone.com",))
        p = lambda: probes(routes=good_routes("gone.com"), nx={"gone.com"})  # noqa: E731
        levels = [service.run_pass(s, p(), now=NOW + timedelta(days=i))[0] for i in range(4)]
        self.assertEqual([x["status"] for x in levels], ["error"] * 4)
        self.assertEqual([len(x["changes"]) for x in levels], [0, 1, 0, 0])
        self.assertEqual(levels[1]["changes"][0]["kind"], "check_failed")

    def test_failure_change_unit(self):
        err = {"status": "error", "error": "dns_failure"}
        self.assertEqual(service.failure_change([], err), [])
        self.assertEqual(service.failure_change([{"status": "ok"}], err), [])
        self.assertEqual(len(service.failure_change([{"status": "error"}], err)), 1)
        self.assertEqual(len(service.failure_change([{"status": "error"}, {"status": "ok"}], err)), 1)
        self.assertEqual(service.failure_change([{"status": "error"}, {"status": "error"}], err), [])
        self.assertEqual(service.failure_change([{"status": "error"}], {"status": "ok"}), [])

    def test_history_capped_and_full_result_only_recent(self):
        s, _ = setup_store()
        did = s.domains()[0]["id"]
        res = {"checkedAt": "x", "status": "ok", "score": 90, "grade": "A"}
        for _ in range(12):
            s.save_check(did, res, {"findings": []}, keep=10)
        rows = s.q("SELECT result FROM checks WHERE domain_id=?", (did,))
        self.assertEqual(len(rows), 10)
        self.assertEqual(sum(r["result"] is not None for r in rows), 5)


class ChangeDetection(unittest.TestCase):
    """Direct checks of engine/monitor.diff used by the mutation run."""

    def snap(self, **kw):
        base = {"checkedAt": "t", "score": 90, "grade": "A", "findings": [], "pending": [], "unknown": [],
                "mx": ["10 mx1"], "ns": ["ns1"], "a": ["1.1.1.1"], "aaaa": None, "caa": [], "dkim": ["google"],
                "spf": "v=spf1 -all", "spfAll": "-", "dmarcPolicy": "reject", "dmarcPct": 100, "dnssecDs": True,
                "headers": ["strict-transport-security"], "tlsIssuer": "LE", "tlsValidTo": "2026-12-01",
                "domainExpires": "2027-01-01"}
        base.update(kw)
        return base

    def fields(self, prev, cur):
        return {(c["kind"], c["field"], c["severity"]) for c in diff(prev, cur)}

    def test_no_prev_no_changes_and_equal(self):
        self.assertEqual(diff(None, self.snap()), [])
        self.assertEqual(diff(None, self.snap(findings=["dmarc_missing"], score=40)), [])
        self.assertEqual(diff(self.snap(), self.snap()), [])

    def test_each_field(self):
        p = self.snap()
        self.assertEqual(self.fields(p, self.snap(dmarcPolicy="quarantine")), {("weakened", "dmarcPolicy", "high")})
        self.assertEqual(self.fields(self.snap(dmarcPolicy="none"), self.snap(dmarcPolicy="quarantine")),
                         {("strengthened", "dmarcPolicy", "info")})
        self.assertEqual(self.fields(p, self.snap(dmarcPolicy=None)), {("weakened", "dmarcPolicy", "high")})
        self.assertEqual(self.fields(p, self.snap(dmarcPolicy=None, unknown=["dmarc"])), set())
        self.assertEqual(self.fields(p, self.snap(dmarcPct=50)), {("weakened", "dmarcPct", "medium")})
        self.assertEqual(self.fields(p, self.snap(dmarcPct=100)), set())
        self.assertEqual(self.fields(self.snap(dmarcPct=50), self.snap(dmarcPct=100)), set())
        self.assertEqual(self.fields(p, self.snap(spfAll="~")), {("weakened", "spfAll", "high")})
        self.assertEqual(self.fields(self.snap(spfAll="~"), self.snap(spfAll="-")), set())
        self.assertEqual(self.fields(p, self.snap(mx=["10 other"])), {("changed", "mx", "high")})
        self.assertEqual(self.fields(p, self.snap(mx=None)), set())
        self.assertEqual(self.fields(p, self.snap(ns=["ns9"])), {("changed", "ns", "high")})
        self.assertEqual(self.fields(p, self.snap(dkim=[])), {("changed", "dkim", "medium")})
        self.assertEqual(self.fields(p, self.snap(dnssecDs=False)), {("weakened", "dnssecDs", "high")})
        self.assertEqual(self.fields(p, self.snap(dnssecDs=None)), set())
        self.assertEqual(self.fields(p, self.snap(headers=[])), {("weakened", "headers", "medium")})
        self.assertEqual(self.fields(p, self.snap(headers=None)), set())
        self.assertEqual(self.fields(p, self.snap(tlsValidTo="2027-03-01")), {("renewed", "tlsValidTo", "info")})
        self.assertEqual(self.fields(p, self.snap(tlsValidTo="2026-11-01")), set())
        self.assertEqual(self.fields(p, self.snap(domainExpires="2028-01-01")), {("renewed", "domainExpires", "info")})
        self.assertEqual(self.fields(p, self.snap(tlsIssuer="ZeroSSL")), {("changed", "tlsIssuer", "low")})

    def test_score_drop_threshold_and_suppression(self):
        p = self.snap()
        self.assertEqual(self.fields(p, self.snap(score=85)), {("score_drop", "score", "medium")})
        self.assertEqual(self.fields(p, self.snap(score=86)), set())
        self.assertEqual(self.fields(p, self.snap(score=50, pending=["tls_unreachable"])), set())
        self.assertEqual(self.fields(p, self.snap(score=50, unknown=["tls"])), set())

    def test_findings_new_and_resolved(self):
        c = diff(self.snap(findings=["dmarc_missing"]), self.snap(findings=["spf_missing"]))
        self.assertEqual({(x["kind"], x["field"]) for x in c}, {("new_problem", "spf_missing"), ("resolved", "dmarc_missing")})
        self.assertEqual(c[0]["kind"], "new_problem")      # most severe first
        c = diff(self.snap(findings=["dmarc_missing"]), self.snap(mx=["10 other"]))
        self.assertEqual([x["kind"] for x in c], ["changed", "resolved"])

    def test_snapshot_pending_then_confirmed(self):
        res = {"checkedAt": "t", "score": 50, "grade": "D", "dns": {}, "email": {}, "http": None, "tls": None,
               "registration": {}, "findings": [{"code": "tls_unreachable", "severity": "high", "network": True}]}
        s1 = snapshot(res, {"findings": [], "pending": []})
        self.assertEqual((s1["findings"], s1["pending"]), ([], ["tls_unreachable"]))
        s2 = snapshot(res, s1)
        self.assertEqual((s2["findings"], s2["pending"]), (["tls_unreachable"], []))


class FakeSenders(Senders):
    def __init__(self, fail=None):
        super().__init__(SmtpConfig(host="smtp.invalid"), env={})
        self.sent, self.fail = [], fail

    def email(self, cfg, subject, text):
        self._go("email", (cfg, subject, text))

    def slack(self, cfg, subject, text):
        self._go("slack", (cfg, text))

    def webhook(self, cfg, payload):
        self._go("webhook", (cfg, payload))

    def _go(self, kind, data):
        if self.fail == kind:
            raise UtilError("delivery_failed", "nope https://hooks.slack.com/services/T000/B000/SECRETSECRETSECRET")
        self.sent.append((kind, data))


class Alerts(unittest.TestCase):
    def make(self):
        s, wid = setup_store()
        s.add_channel(wid, "email", {"to": ["ops@acme.test"]})
        s.add_channel(wid, "slack", {"url_env": "SLACK_URL"}, "critical")
        s.add_channel(wid, "webhook", {"url_env": "HOOK_URL"}, "info")
        return s, wid

    def test_levels_routing_and_mark_delivered(self):
        s, wid = self.make()
        s.enqueue(wid, "warning", {"level": "warning", "domains": [
            {"domain": "ex.com", "grade": "B", "changes": [{"severity": "medium", "message": "DMARC pct lowered"}]}]})
        f = FakeSenders()
        log = deliver(s, f)
        self.assertEqual([k for _, k, st in log if st == "sent"], ["email", "webhook"])
        self.assertEqual([k for _, k, st in log if st == "skipped"], ["slack"])
        self.assertIn("DMARC pct lowered", f.sent[0][1][2])
        self.assertEqual(s.pending_alerts(), [])

    def test_dry_run_sends_nothing(self):
        s, wid = self.make()
        s.enqueue(wid, "critical", {"level": "critical", "domains": []})
        f = FakeSenders()
        log = deliver(s, f, dry_run=True)
        self.assertEqual(f.sent, [])
        self.assertEqual({st for _, _, st in log}, {"dry_run"})
        self.assertEqual(len(s.pending_alerts()), 1)

    def test_failure_retried_and_error_redacted(self):
        s, wid = self.make()
        s.enqueue(wid, "critical", {"level": "critical", "domains": []})
        for _ in range(6):
            deliver(s, FakeSenders(fail="slack"))
        row = s.one("SELECT * FROM outbox")
        self.assertEqual(row["attempts"], 5)
        self.assertIsNone(row["delivered"])
        self.assertEqual(row["last_error"], "slack: delivery_failed")

    def test_real_senders_need_env_and_validate(self):
        posts = []
        sd = Senders(None, env={"SLACK_URL": "https://evil.example/hook", "HOOK_URL": "https://hooks.example/x",
                                "SEC": "k"}, post=lambda u, b, h: posts.append((u, b, h)) or 200)
        with self.assertRaises(UtilError) as cm:
            sd.slack({"url_env": "SLACK_URL"}, "s", "t")
        self.assertEqual(cm.exception.code, "invalid_channel")
        with self.assertRaises(UtilError) as cm:
            sd.slack({"url_env": "MISSING"}, "s", "t")
        self.assertEqual(cm.exception.code, "missing_secret")
        with self.assertRaises(UtilError):
            sd.email({"to": ["a@b.c"]}, "s", "t")         # no SMTP configured
        sd.webhook({"url_env": "HOOK_URL", "secret_env": "SEC"}, {"level": "info", "domains": []})
        url, body, headers = posts[0]
        import hashlib
        import hmac
        expect = hmac.new(b"k", headers["X-DomainGuard-Timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-DomainGuard-Signature"], "sha256=" + expect)

    def test_smtp_flow_with_fake_server(self):
        calls = []

        class FakeSMTP:
            def starttls(self, context=None):
                calls.append("starttls")

            def login(self, u, p):
                calls.append(("login", u, p))

            def send_message(self, m):
                calls.append(("send", m["To"], m["Subject"]))

            def quit(self):
                calls.append("quit")
        sd = Senders(SmtpConfig(host="smtp.invalid", user="me", password_env="PW"), env={"PW": "pw"},
                     smtp_factory=lambda c: FakeSMTP())
        sd.email({"to": ["a@b.c", "not-an-address"]}, "subj", "body")
        self.assertEqual(calls, ["starttls", ("login", "me", "pw"), ("send", "a@b.c", "subj"), "quit"])

    def test_webhook_ssrf_guard(self):
        with self.assertRaises(UtilError) as cm:
            https_post_json("https://internal.test/x", b"{}", {}, resolver=lambda h: ["169.254.169.254"])
        self.assertEqual(cm.exception.code, "blocked_address")
        with self.assertRaises(UtilError):
            https_post_json("https://x.test/x", b"{}", {}, resolver=lambda h: ["10.0.0.5"])
        with self.assertRaises(UtilError) as cm:
            https_post_json("http://x.test/x", b"{}", {}, resolver=lambda h: ["93.184.216.34"])
        self.assertEqual(cm.exception.code, "invalid_url")
        with self.assertRaises(UtilError):
            https_post_json("https://x.test/x", b"{}", {}, resolver=lambda h: ["64:ff9b::a00:1"])


class ReportAndConfig(unittest.TestCase):
    def test_report_white_label_and_escaping(self):
        s, wid = setup_store()
        s.x("UPDATE workspaces SET brand_name=?, brand_color=? WHERE id=?", ("<b>Evil</b> Agency", "red;}", wid))
        service.run_pass(s, probes(), now=NOW)
        html = render_html(s, wid, NOW + timedelta(days=1))
        self.assertIn("&lt;b&gt;Evil&lt;/b&gt; Agency", html)
        self.assertNotIn("<b>Evil</b>", html)
        self.assertIn("#1f6feb", html)                # invalid colour replaced
        self.assertIn("ex.com", html)

    def test_config_rejects_inline_secrets_and_bad_values(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.toml")
            with open(p, "w") as fh:
                fh.write('[smtp]\nhost="smtp.x"\npassword="hunter2"\n')
            with self.assertRaisesRegex(ValueError, "environment variable"):
                config.load(p)
            with open(p, "w") as fh:
                fh.write('[checks]\ntimeoutSecs=999\n')
            with self.assertRaises(ValueError):
                config.load(p)
            with open(p, "w") as fh:
                fh.write('db="x.db"\n[checks]\ndnsResolver="cloudflare"\n[imap]\nhost="imap.x"\nuser="rua"\n'
                         '[dmarc]\ndir="/tmp/in"\n[schedule]\ninterval_hours=6\n')
            c = config.load(p)
            self.assertEqual((c.checks["dnsResolver"], c.imap.password_env, c.interval_hours), ("cloudflare",
                             "DOMAINGUARD_IMAP_PASSWORD", 6.0))

    def test_scheduler_run_once_and_lock(self):
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "dg.sqlite3")
            s = Store(db)
            wid = s.add_workspace("A")
            s.add_domains(wid, ["ex.com"])
            s.add_channel(wid, "webhook", {"url_env": "X"}, "info")
            cfg = config.Config(db=db, dmarc_dir=os.path.join(os.path.dirname(__file__), "fixtures", "dmarc"),
                                dmarc_default_workspace="A")
            out = run_once(s, cfg, probes=probes(), senders=FakeSenders(), dry_run=True)
            self.assertEqual((out["checked"], out["errors"], out["dmarc"]["new"]), (1, 0, 3))
            fh = lock(db)
            try:
                with self.assertRaises(AlreadyRunning):
                    lock(db)
            finally:
                fh.close()
            lock(db).close()


if __name__ == "__main__":
    unittest.main()
