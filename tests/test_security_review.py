"""One test (or more) per finding of the independent security review of 2026-10-14 (see REVIEW.md)."""
import re
import sqlite3
import ssl
import tempfile
import time
import unittest
from email.mime.application import MIMEApplication
from email.mime.message import MIMEMessage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from domainguard.auth import RateLimiter, hash_password
from domainguard.dmarc import ingest
from domainguard.dmarc import intake
from domainguard.dmarc.intake import ImapConfig, classify_message, from_directory, from_imap, imap_connect
from domainguard.dmarc.parser import aligned, parse_file
from domainguard.psl import org_domain
from domainguard.store import Store
from domainguard.web.app import create_app
from tests.test_dmarc import FIX, TODAY, FakeImap, imap_run, ingest_dir, monitored_store

ROOT = Path(__file__).resolve().parent.parent
GOOGLE_EML = (FIX / "google-aggregate.eml").read_bytes()
GOOGLE_XML = (FIX / "google-example.com.xml").read_bytes()


def nested(depth):
    inner = MIMEText("x")
    for _ in range(depth):
        m = MIMEMultipart()
        m.attach(inner)
        inner = m
    return inner.as_bytes()


class F1PoisonMessages(unittest.TestCase):
    def test_one_poison_message_does_not_stop_the_run_and_is_marked_seen(self):
        real = intake.classify_message

        def boom(raw):
            if raw == b"POISON":
                raise RecursionError("crafted")
            return real(raw)
        with mock.patch.object(intake, "classify_message", boom):
            out, c, _ = imap_run({b"1": b"POISON", b"2": GOOGLE_EML})
        self.assertEqual((out["poison"], out["new"]), (1, 1))
        self.assertEqual(c.flags[b"1"], ["(\\Seen)"])

    def test_poison_moved_to_quarantine_folder(self):
        with mock.patch.object(intake, "classify_message", side_effect=ValueError("x")):
            out, c, _ = imap_run({b"1": b"x"}, cfg=ImapConfig(host="h", user="u", quarantine_folder="Quarantine"),
                                 caps=("MOVE",))
        self.assertEqual(c.moved, [(b"1", "Quarantine")])

    def test_poison_file_in_directory_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "a.eml").write_bytes(b"POISON")
            Path(d, "b.eml").write_bytes(GOOGLE_EML)
            real = intake.classify_message
            with mock.patch.object(intake, "classify_message",
                                   lambda raw: (_ for _ in ()).throw(MemoryError()) if raw == b"POISON" else real(raw)):
                s, _ = monitored_store()
                out = ingest_dir(s, d)
        self.assertEqual((out["poison"], out["new"]), (1, 1))

    def test_mime_depth_bounded(self):
        self.assertEqual(classify_message(nested(intake.MAX_DEPTH + 3))[0], "too_complex")
        self.assertEqual(classify_message(nested(3))[0], "other")

    def test_mime_part_count_bounded(self):
        m = MIMEMultipart()
        for _ in range(intake.MAX_PARTS + 5):
            m.attach(MIMEText("x"))
        self.assertEqual(classify_message(m.as_bytes())[0], "too_complex")

    def test_message_flagged_only_after_successful_store(self):
        def failing_sink(reps):
            raise sqlite3.OperationalError("database is locked")
        c = FakeImap("h", 993, {b"1": GOOGLE_EML})
        with self.assertRaises(sqlite3.OperationalError):
            from_imap(ImapConfig(host="h", user="u"), failing_sink, connect=lambda h, p: c,
                      env={"DOMAINGUARD_IMAP_PASSWORD": "pw"})
        self.assertEqual(c.flags, {})               # stays unseen: retried next run

    def test_reports_stored_per_message(self):
        calls = []
        c = FakeImap("h", 993, {b"1": GOOGLE_EML, b"2": GOOGLE_EML})
        from_imap(ImapConfig(host="h", user="u"), lambda reps: calls.append(len(reps)), connect=lambda h, p: c,
                  env={"DOMAINGUARD_IMAP_PASSWORD": "pw"})
        self.assertEqual(calls, [1, 1])


class F2ImapTls(unittest.TestCase):
    def test_default_context_verifies_certificates(self):
        with mock.patch("imaplib.IMAP4_SSL") as m:
            imap_connect("imap.example", 993)
        ctx = m.call_args.kwargs["ssl_context"]
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)


class F3WorkspaceScoping(unittest.TestCase):
    def test_reports_belong_to_the_monitoring_workspace_only(self):
        s = Store(":memory:")
        wa, wb = s.add_workspace("A"), s.add_workspace("B")
        s.add_domains(wa, ["example.com"])
        s.add_domains(wb, ["other.com"])
        ingest_dir(s)
        self.assertTrue(s.dmarc_daily(wa, "example.com", 30, TODAY))
        self.assertEqual(s.dmarc_daily(wb, "example.com", 30, TODAY), [])
        self.assertEqual(s.dmarc_sources(wb, "example.com", 30, TODAY), [])

    def test_domain_in_two_workspaces_gets_a_copy_each(self):
        s = Store(":memory:")
        wa, wb = s.add_workspace("A"), s.add_workspace("B")
        s.add_domains(wa, ["example.com"])
        s.add_domains(wb, ["example.com"])
        out = ingest_dir(s)
        self.assertEqual(out["new"], 6)
        self.assertEqual(s.dmarc_daily(wa, "example.com", 30, TODAY), s.dmarc_daily(wb, "example.com", 30, TODAY))

    def test_single_tenant_default_workspace(self):
        s = Store(":memory:")
        w = s.add_workspace("Solo")
        out = ingest_dir(s, default_workspace=w)
        self.assertEqual((out["new"], out["unmonitored"]), (3, 0))

    def test_web_detail_shows_only_own_workspace_data(self):
        s = Store(":memory:")
        wa, wb = s.add_workspace("A"), s.add_workspace("B")
        s.add_domains(wa, ["ex.com"])
        s.add_domains(wb, ["ex.com"])
        rep = parse_file(GOOGLE_XML.replace(b"<domain>example.com</domain><adkim>", b"<domain>ex.com</domain><adkim>")
                         .replace(b"1760313600", str(int(time.time())).encode()))
        s.save_report(wa, rep)
        uid = s.add_user("bob", hash_password("a long password 1"))
        s.add_member(uid, wb)
        c = TestClient(create_app(s), base_url="https://testserver")
        page = c.get("/login")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        c.post("/login", data={"username": "bob", "password": "a long password 1", "csrf": csrf})
        did = s.domains(wb)[0]["id"]
        html = c.get(f"/w/{wb}/d/{did}").text
        self.assertNotIn("192.0.2.10", html)
        self.assertIn("No DMARC aggregate reports yet", html)


class F4UnmonitoredDedupCaps(unittest.TestCase):
    def test_unmonitored_domains_dropped(self):
        s, _ = monitored_store("other.com")
        out = ingest_dir(s)
        self.assertEqual((out["new"], out["unmonitored"]), (0, 5))
        self.assertEqual(s.one("SELECT COUNT(*) n FROM dmarc_rows")["n"], 0)

    def test_dedup_key_includes_domain(self):
        s, wid = monitored_store("example.com", "example.org")
        a = parse_file(GOOGLE_XML)
        b = parse_file(GOOGLE_XML.replace(b"<domain>example.com</domain><adkim>", b"<domain>example.org</domain><adkim>"))
        self.assertTrue(s.save_report(wid, a))
        self.assertTrue(s.save_report(wid, b))        # same org + report_id, other domain: not a duplicate
        self.assertFalse(s.save_report(wid, a))

    def test_per_message_row_cap(self):
        s, _ = monitored_store()
        out = ingest(s, lambda sink: from_directory(FIX, sink), max_rows_per_message=3)
        self.assertEqual(out["new"], 1)                # only the 1-record namespaced report fits
        self.assertEqual(out["message_row_cap"], 4)

    def test_per_run_row_cap_stops_and_leaves_rest_unseen(self):
        s, _ = monitored_store()
        msgs = {b"1": GOOGLE_EML, b"2": GOOGLE_EML.replace(b"1234567890123456789", b"999")}
        made = {}

        def connect(h, p):
            made["c"] = FakeImap(h, p, msgs)
            return made["c"]
        out = ingest(s, lambda sink: from_imap(ImapConfig(host="h", user="u"), sink, connect=connect,
                                               env={"DOMAINGUARD_IMAP_PASSWORD": "pw"}), max_rows_per_run=5)
        self.assertTrue(out["stopped_at_cap"])
        self.assertEqual(out["new"], 1)
        self.assertEqual(set(made["c"].flags), {b"1"})


class F5ImapMove(unittest.TestCase):
    cfg = ImapConfig(host="h", user="u", processed_folder="Processed")

    def test_failed_copy_never_deletes(self):
        out, c, _ = imap_run({b"1": GOOGLE_EML}, cfg=self.cfg, copy_ok=False, caps=("UIDPLUS",))
        self.assertEqual(c.flags[b"1"], ["(\\Seen)"])
        self.assertEqual(c.expunged, [])

    def test_copy_then_uid_expunge_own_uid_only(self):
        out, c, _ = imap_run({b"1": GOOGLE_EML}, cfg=self.cfg, caps=("UIDPLUS",))
        self.assertEqual((c.copied, c.flags[b"1"], c.expunged), ([b"1"], ["(\\Deleted)"], [b"1"]))

    def test_without_uidplus_no_expunge(self):
        out, c, _ = imap_run({b"1": GOOGLE_EML}, cfg=self.cfg)
        self.assertEqual((c.flags[b"1"], c.expunged), (["(\\Deleted)"], []))

    def test_uid_move_preferred(self):
        out, c, _ = imap_run({b"1": GOOGLE_EML}, cfg=self.cfg, caps=("MOVE", "UIDPLUS"))
        self.assertEqual((c.moved, c.copied), ([(b"1", "Processed")], []))


class LowFindings(unittest.TestCase):
    def client(self):
        s = Store(":memory:")
        w = s.add_workspace("A")
        for u in ("alice", "bob"):
            s.add_member(s.add_user(u, hash_password("a long password 1")), w)
        return s, w, TestClient(create_app(s), base_url="https://testserver")

    def login(self, c, user, pw):
        page = c.get("/login")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        return c.post("/login", data={"username": user, "password": pw, "csrf": csrf}, follow_redirects=False)

    def test_only_failed_logins_count_and_key_is_ip_plus_user(self):
        s, w, c = self.client()
        for _ in range(8):
            self.assertEqual(self.login(c, "alice", "a long password 1").status_code, 303)
        for _ in range(5):
            self.assertEqual(self.login(c, "bob", "wrong password!!").status_code, 401)
        self.assertEqual(self.login(c, "bob", "a long password 1").status_code, 429)
        self.assertEqual(self.login(c, "alice", "a long password 1").status_code, 303)

    def test_save_report_is_atomic(self):
        s, wid = monitored_store()
        rep = parse_file(GOOGLE_XML)
        rep["records"][2]["count"] = None            # NOT NULL violation in the middle of the rows
        with self.assertRaises(sqlite3.IntegrityError):
            s.save_report(wid, rep)
        self.assertEqual(s.one("SELECT COUNT(*) n FROM dmarc_reports")["n"], 0)
        self.assertEqual(s.one("SELECT COUNT(*) n FROM dmarc_rows")["n"], 0)
        rep["records"][2]["count"] = 5
        self.assertTrue(s.save_report(wid, rep))

    def test_no_free_text_message_in_url(self):
        s, w, c = self.client()
        self.login(c, "alice", "a long password 1")
        html = c.get(f"/w/{w}?msg=Your+account+is+suspended&added=1&existing=0&invalid=0&over=0").text
        self.assertNotIn("suspended", html)
        self.assertIn("Added 1, already present 0, invalid 0", html)
        self.assertNotIn("Added", c.get(f"/w/{w}?added=x&existing=0&invalid=0&over=0").text)

    def test_rate_limiter_memory_bound(self):
        rl = RateLimiter(5, 300, clock=lambda: 1.0)
        for i in range(25000):
            rl.hit(f"k{i}")
        self.assertLessEqual(len(rl.hits), RateLimiter.MAX_KEYS + 1)

    def test_public_suffix_list_alignment(self):
        self.assertEqual(org_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(org_domain("mail.shop.example.com.au"), "example.com.au")
        self.assertEqual(org_domain("foo.bar.ck"), "foo.bar.ck")          # wildcard *.ck
        self.assertEqual(org_domain("www.ck"), "www.ck")                  # exception !www.ck
        self.assertFalse(aligned("x.github.io", "y.github.io", "r"))     # private section suffix
        self.assertTrue(aligned("mail.example.gov.pl", "example.gov.pl", "r"))
        self.assertFalse(aligned("other.gov.pl", "example.gov.pl", "r"))

    def test_pinned_hash_locked_dependencies(self):
        lock = (ROOT / "requirements.lock").read_text()
        for dep in ("defusedxml", "fastapi", "jinja2", "python-multipart", "uvicorn", "starlette", "pydantic"):
            m = re.search(rf"^{dep}==[\w.]+ \\\n\s+--hash=sha256:[0-9a-f]{{64}}", lock, re.M)
            self.assertIsNotNone(m, dep)
        self.assertIn("--require-hashes -r requirements.lock", (ROOT / "Dockerfile").read_text())
        self.assertIn("cp domainguard.example.toml domainguard.toml", (ROOT / "docker-compose.yml").read_text())

    def test_forensic_detected_beyond_the_first_parts_and_inside_rfc822(self):
        m = MIMEMultipart()
        for _ in range(60):
            m.attach(MIMEText("filler"))
        m.attach(MIMEApplication(GOOGLE_XML, "xml", Name="r.xml"))
        fb = MIMEText("Feedback-Type: auth-failure\n")
        fb.replace_header("Content-Type", "message/feedback-report")
        m.attach(fb)
        self.assertEqual(classify_message(m.as_bytes())[0], "forensic")
        outer = MIMEMultipart()
        outer.attach(MIMEText("fwd"))
        outer.attach(MIMEMessage(__import__("email").message_from_bytes((FIX / "forensic.eml").read_bytes())))
        self.assertEqual(classify_message(outer.as_bytes())[0], "forensic")

    def test_rfc822_wrapped_aggregate_unwrapped(self):
        outer = MIMEMultipart()
        outer.attach(MIMEText("Forwarded report"))
        outer.attach(MIMEMessage(__import__("email").message_from_bytes(GOOGLE_EML)))
        kind, blobs = classify_message(outer.as_bytes())
        self.assertEqual(kind, "aggregate")
        self.assertEqual(parse_file(blobs[0])["report_id"], "1234567890123456789")


if __name__ == "__main__":
    unittest.main()
