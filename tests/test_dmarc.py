import gzip
import io
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from domainguard.dmarc import StoreSink, ingest, parser
from domainguard.dmarc.intake import ImapConfig, classify_message, from_directory, from_imap
from domainguard.dmarc.parser import ReportError, aligned, evaluate_record, extract_xml, parse_aggregate, parse_file
from domainguard.store import Store

FIX = Path(__file__).parent / "fixtures" / "dmarc"
TODAY = datetime(2025, 10, 20, tzinfo=timezone.utc)


def rec(header_from="example.com", dkim=(), spf=(), envelope_from=None):
    return {"header_from": header_from, "envelope_from": envelope_from,
            "dkim": [{"domain": d, "selector": None, "result": r} for d, r in dkim],
            "spf": [{"domain": d, "scope": s, "result": r} for d, s, r in spf]}


class Alignment(unittest.TestCase):
    def test_relaxed_and_strict(self):
        self.assertTrue(aligned("example.com", "example.com", "s"))
        self.assertTrue(aligned("Example.COM.", "example.com", "s"))
        self.assertFalse(aligned("mail.example.com", "example.com", "s"))
        self.assertTrue(aligned("mail.example.com", "example.com", "r"))
        self.assertTrue(aligned("example.com", "news.example.com", "r"))
        self.assertFalse(aligned("example.net", "example.com", "r"))
        self.assertFalse(aligned("evil-example.com", "example.com", "r"))
        self.assertTrue(aligned("a.example.co.uk", "b.example.co.uk", "r"))
        self.assertFalse(aligned("other.co.uk", "example.co.uk", "r"))
        self.assertFalse(aligned(None, "example.com", "r"))
        self.assertFalse(aligned("example.com", None, "r"))

    def test_dkim_only(self):
        r = evaluate_record(rec(dkim=[("mail.example.com", "pass")], spf=[("esp.net", "mfrom", "pass")]), "r", "r")
        self.assertEqual(r, {"dkim_aligned": True, "spf_aligned": False, "dmarc_pass": True})
        r = evaluate_record(rec(dkim=[("mail.example.com", "pass")]), "s", "r")
        self.assertEqual(r, {"dkim_aligned": False, "spf_aligned": False, "dmarc_pass": False})

    def test_dkim_must_pass(self):
        r = evaluate_record(rec(dkim=[("example.com", "fail"), ("example.com", "temperror")]), "r", "r")
        self.assertFalse(r["dkim_aligned"])
        r = evaluate_record(rec(dkim=[("other.net", "pass"), ("example.com", "pass")]), "r", "r")
        self.assertTrue(r["dkim_aligned"])

    def test_spf_only(self):
        r = evaluate_record(rec(spf=[("bounce.example.com", "mfrom", "pass")]), "r", "r")
        self.assertEqual(r, {"dkim_aligned": False, "spf_aligned": True, "dmarc_pass": True})
        r = evaluate_record(rec(spf=[("bounce.example.com", "mfrom", "pass")]), "r", "s")
        self.assertFalse(r["spf_aligned"])
        r = evaluate_record(rec(spf=[("example.com", None, "softfail")]), "r", "r")
        self.assertFalse(r["spf_aligned"])

    def test_spf_helo_scope_ignored_and_envelope_fallback(self):
        r = evaluate_record(rec(spf=[("example.com", "helo", "pass")]), "r", "r")
        self.assertFalse(r["spf_aligned"])
        r = evaluate_record(rec(spf=[(None, "mfrom", "pass")], envelope_from="example.com"), "r", "s")
        self.assertTrue(r["spf_aligned"])
        r = evaluate_record(rec(spf=[(None, "mfrom", "pass")], envelope_from="esp.net"), "r", "r")
        self.assertFalse(r["spf_aligned"])

    def test_both(self):
        r = evaluate_record(rec(dkim=[("example.com", "pass")], spf=[("example.com", None, "pass")]), "s", "s")
        self.assertEqual(r, {"dkim_aligned": True, "spf_aligned": True, "dmarc_pass": True})


class Parsing(unittest.TestCase):
    def test_google_sample(self):
        r = parse_file((FIX / "google-example.com.xml").read_bytes())
        self.assertEqual((r["org_name"], r["report_id"], r["domain"], r["day"]),
                         ("google.com", "1234567890123456789", "example.com", "2025-10-13"))
        self.assertEqual(r["policy"], {"domain": "example.com", "adkim": "r", "aspf": "r", "p": "quarantine",
                                       "sp": "none", "pct": 100})
        got = [(x["source_ip"], x["count"], x["dkim_aligned"], x["spf_aligned"], x["dmarc_pass"]) for x in r["records"]]
        self.assertEqual(got, [("192.0.2.10", 100, True, True, True), ("198.51.100.7", 20, True, False, True),
                               ("203.0.113.5", 5, False, False, False), ("2001:db8::25", 3, False, False, False)])
        self.assertEqual(r["records"][2]["disposition"], "quarantine")

    def test_day_is_begin_of_range(self):
        x = (FIX / "google-example.com.xml").read_bytes().replace(b"<begin>1760313600</begin><end>1760399999</end>",
                                                                   b"<begin>1760396400</begin><end>1760482799</end>")
        self.assertEqual(parse_aggregate(x)["day"], "2025-10-13")

    def test_any_dtd_refused(self):
        x = b'<?xml version="1.0"?><!DOCTYPE feedback><feedback/>'
        with self.assertRaises(ReportError) as cm:
            parse_aggregate(x)
        self.assertEqual(cm.exception.code, "unsafe_xml")

    def test_zip_gzip_same_content(self):
        a = parse_file((FIX / "google-example.com.zip").read_bytes())
        b = parse_file((FIX / "microsoft-example.com.xml.gz").read_bytes())
        self.assertEqual(len(a["records"]), 4)
        self.assertEqual(b["org_name"], "Enterprise Outlook")
        self.assertEqual([x["count"] for x in a["records"]], [x["count"] for x in b["records"]])

    def test_dmarcbis_namespace_and_strict(self):
        r = parse_file((FIX / "dmarcbis-namespaced.xml").read_bytes())
        self.assertEqual(r["policy"]["adkim"], "s")
        self.assertFalse(r["records"][0]["dkim_aligned"])     # mail.example.com vs example.com, strict
        self.assertEqual(r["policy"]["pct"], 100)

    def test_xxe_and_billion_laughs_refused(self):
        for name in ("xxe.xml", "billion-laughs.xml"):
            with self.assertRaises(ReportError) as cm:
                parse_file((FIX / name).read_bytes())
            self.assertEqual(cm.exception.code, "unsafe_xml")
            self.assertNotIn("passwd", str(cm.exception))

    def test_not_aggregate_and_bad_xml(self):
        with self.assertRaises(ReportError) as cm:
            parse_aggregate(b"<html><body>hi</body></html>")
        self.assertEqual(cm.exception.code, "not_aggregate")
        with self.assertRaises(ReportError) as cm:
            parse_aggregate(b"<feedback><unclosed></feedback>")
        self.assertEqual(cm.exception.code, "bad_xml")
        with self.assertRaises(ReportError) as cm:
            extract_xml(b"%PDF-1.4 nope")
        self.assertEqual(cm.exception.code, "unknown_format")

    def test_bad_ip_records_skipped_counts_clamped(self):
        x = (FIX / "google-example.com.xml").read_bytes().replace(b"192.0.2.10", b"not-an-ip") \
            .replace(b"<count>20</count>", b"<count>-5</count>").replace(b"<pct>100</pct>", b"<pct>900</pct>")
        r = parse_aggregate(x)
        self.assertEqual(len(r["records"]), 3)
        self.assertEqual(r["records"][0]["count"], 0)
        self.assertEqual(r["policy"]["pct"], 100)

    def test_gzip_bomb(self):
        bomb = gzip.compress(b"<" + b"a" * (parser.MAX_XML + 10))
        with self.assertRaises(ReportError) as cm:
            extract_xml(bomb)
        self.assertIn(cm.exception.code, ("zip_bomb", "too_large"))

    def test_ratio_cap(self):
        old = parser.MAX_RATIO
        parser.MAX_RATIO = 2
        try:
            data = gzip.compress(b" " * (3 * 1024 * 1024))
            with self.assertRaises(ReportError) as cm:
                extract_xml(data)
            self.assertEqual(cm.exception.code, "zip_bomb")
        finally:
            parser.MAX_RATIO = old

    def test_zip_bomb_and_member_limits(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("r.xml", b" " * (12 * 1024 * 1024))
        old = parser.MAX_XML
        parser.MAX_XML = 1024 * 1024
        try:
            with self.assertRaises(ReportError) as cm:
                extract_xml(b.getvalue())
            self.assertEqual(cm.exception.code, "too_large")
        finally:
            parser.MAX_XML = old
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            for i in range(parser.MAX_ZIP_MEMBERS + 1):
                z.writestr(f"{i}.xml", b"<feedback/>")
        with self.assertRaises(ReportError):
            extract_xml(b.getvalue())
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("readme.txt", b"x")
        with self.assertRaises(ReportError) as cm:
            extract_xml(b.getvalue())
        self.assertEqual(cm.exception.code, "bad_archive")

    def test_lying_zip_header_still_capped(self):
        """A zip whose central directory understates the size: the streaming cap still stops it."""
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("r.xml", b" " * (3 * 1024 * 1024))
        data = bytearray(b.getvalue())
        old = parser.MAX_XML
        parser.MAX_XML = 1024 * 1024
        try:
            with self.assertRaises(ReportError):
                extract_xml(bytes(data))
        finally:
            parser.MAX_XML = old

    def test_input_cap(self):
        with self.assertRaises(ReportError) as cm:
            extract_xml(b"<" + b" " * parser.MAX_INPUT)
        self.assertEqual(cm.exception.code, "too_large")

    def test_record_cap(self):
        old = parser.MAX_RECORDS
        parser.MAX_RECORDS = 2
        try:
            with self.assertRaises(ReportError) as cm:
                parse_file((FIX / "google-example.com.xml").read_bytes())
            self.assertEqual(cm.exception.code, "too_many_records")
        finally:
            parser.MAX_RECORDS = old


def monitored_store(*domains):
    s = Store(":memory:")
    wid = s.add_workspace("Acme")
    s.add_domains(wid, list(domains or ["example.com"]))
    return s, wid


def ingest_dir(s, path=FIX, **kw):
    return ingest(s, lambda sink: from_directory(path, sink), **kw)


class Intake(unittest.TestCase):
    def test_email_with_zip(self):
        kind, blobs = classify_message((FIX / "google-aggregate.eml").read_bytes())
        self.assertEqual(kind, "aggregate")
        self.assertEqual(parse_file(blobs[0])["report_id"], "1234567890123456789")

    def test_forensic_dropped(self):
        self.assertEqual(classify_message((FIX / "forensic.eml").read_bytes()), ("forensic", []))

    def test_directory_dedupe_and_store(self):
        s, wid = monitored_store()
        out = ingest_dir(s)
        self.assertEqual(out["forensic_dropped"], 1)
        self.assertEqual(out["errors"].get("unsafe_xml"), 2)
        # google xml + zip + eml are the same report; microsoft gz and the namespaced one are separate
        self.assertEqual(out["new"], 3)
        self.assertEqual(out["duplicates"], 2)
        self.assertEqual(s.counter("forensic_dropped"), 1)
        again = ingest_dir(s)
        self.assertEqual(again["new"], 0)
        self.assertEqual(s.counter("forensic_dropped"), 2)
        dump = "\n".join(s.db.iterdump())
        self.assertNotIn("alice@example.org", dump)
        self.assertNotIn("Invoice", dump)

    def test_daily_summary_and_sources(self):
        s, wid = monitored_store()
        ingest_dir(s)
        daily = {d["day"]: d for d in s.dmarc_daily(wid, "example.com", 30, TODAY)}
        d13 = daily["2025-10-13"]          # google + microsoft copies of the same data
        self.assertEqual((d13["total"], d13["pass"], d13["fail"]), (256, 240, 16))
        self.assertEqual((d13["dkim_aligned"], d13["spf_aligned"], d13["enforced"], d13["sources"]), (240, 200, 16, 4))
        d14 = daily["2025-10-14"]
        self.assertEqual((d14["total"], d14["pass"], d14["fail"], d14["enforced"]), (7, 0, 7, 7))
        src = {x["source_ip"]: x for x in s.dmarc_sources(wid, "example.com", 30, TODAY)}
        self.assertEqual(src["198.51.100.7"]["total"], 47)
        self.assertEqual(src["198.51.100.7"]["pass"], 40)
        self.assertEqual(s.dmarc_daily(wid, "example.com", 3, TODAY), [])     # window excludes old days


class FakeImap:
    def __init__(self, host, port, messages, caps=(), copy_ok=True):
        self.messages, self.flags, self.copied, self.moved, self.expunged = messages, {}, [], [], []
        self.capabilities, self.copy_ok, self.logged_in = tuple(caps), copy_ok, None

    def login(self, u, p):
        self.logged_in = (u, p)

    def select(self, folder):
        return "OK", [b"1"]

    def uid(self, cmd, *args):
        if cmd == "SEARCH":
            return "OK", [b" ".join(self.messages)]
        if cmd == "FETCH" and args[1] == "(RFC822.SIZE)":
            uid = args[0]
            return "OK", [uid + b" (UID " + uid + b" RFC822.SIZE " + str(len(self.messages[uid])).encode() + b")"]
        if cmd == "FETCH":
            return "OK", [(b"1 (BODY[] {n}", self.messages[args[0]]), b")"]
        if cmd == "STORE":
            self.flags.setdefault(args[0], []).append(args[2])
            return "OK", []
        if cmd == "COPY":
            if not self.copy_ok:
                return "NO", [b"[TRYCREATE] no such mailbox"]
            self.copied.append(args[0])
            return "OK", []
        if cmd == "MOVE":
            self.moved.append((args[0], args[1]))
            return "OK", []
        if cmd == "EXPUNGE":
            self.expunged.append(args[0])
            return "OK", []
        raise AssertionError(cmd)

    def expunge(self):
        raise AssertionError("a folder-wide EXPUNGE would remove other clients' \\Deleted messages")

    def logout(self):
        pass


def imap_run(msgs, cfg=None, store=None, **fake_kw):
    made = {}

    def connect(host, port):
        made["c"] = FakeImap(host, port, msgs, **fake_kw)
        return made["c"]
    s = store or monitored_store()[0]
    out = ingest(s, lambda sink: from_imap(cfg or ImapConfig(host="imap.example", user="rua"), sink, connect=connect,
                                           env={"DOMAINGUARD_IMAP_PASSWORD": "pw"}))
    return out, made["c"], s


class Imap(unittest.TestCase):
    def test_fetch_classify_and_flag(self):
        msgs = {b"1": (FIX / "google-aggregate.eml").read_bytes(), b"2": (FIX / "forensic.eml").read_bytes(),
                b"3": b"Subject: hello\r\n\r\nnot a report"}
        out, c, _ = imap_run(msgs)
        self.assertEqual((out["reports"], out["new"], out["forensic_dropped"], out["messages"]), (1, 1, 1, 3))
        self.assertEqual(out["errors"], {"no_report_attachment": 1})
        self.assertEqual(set(c.flags), {b"1", b"2", b"3"})

    def test_password_only_from_env(self):
        with self.assertRaisesRegex(RuntimeError, "DOMAINGUARD_IMAP_PASSWORD"):
            from_imap(ImapConfig(host="h", user="u"), lambda r: None, connect=lambda h, p: None, env={})

    def test_oversized_message_skipped(self):
        from domainguard.dmarc import intake
        old = intake.MAX_MESSAGE
        intake.MAX_MESSAGE = 5
        try:
            out, c, _ = imap_run({b"9": b"x" * 10})
        finally:
            intake.MAX_MESSAGE = old
        self.assertEqual(out["errors"], {"too_large": 1})
        self.assertEqual(c.flags, {b"9": ["(\\Seen)"]})


if __name__ == "__main__":
    unittest.main()
