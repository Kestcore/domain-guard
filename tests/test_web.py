import re
import time
import unittest

from fastapi.testclient import TestClient

from domainguard import service
from domainguard.auth import RateLimiter, hash_password, verify_password
from domainguard.dmarc.parser import parse_file
from domainguard.store import Store
from domainguard.web.app import create_app
from tests.engine.domainfakes import probes
from pathlib import Path

PW = "correct horse battery"
FIX = Path(__file__).parent / "fixtures" / "dmarc"


def csrf_of(html):
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hash = hash_password(PW)

    def setUp(self):
        self.s = Store(":memory:")
        self.wa = self.s.add_workspace("Acme")
        self.wb = self.s.add_workspace("Beta")
        self.s.add_domains(self.wa, ["ex.com"])
        self.s.add_domains(self.wb, ["beta.com"])
        uid = self.s.add_user("alice", self.hash)
        self.s.add_member(uid, self.wa)
        self.s.add_user("root", self.hash, is_admin=True)
        self.c = TestClient(create_app(self.s, secure_cookies=True), base_url="https://testserver")

    def login(self, user="alice", pw=PW, client=None):
        c = client or self.c
        page = c.get("/login")
        return c.post("/login", data={"username": user, "password": pw, "csrf": csrf_of(page.text)},
                      follow_redirects=False)


class Auth(Base):
    def test_password_hashing(self):
        self.assertTrue(self.hash.startswith("scrypt$"))
        self.assertTrue(verify_password(PW, self.hash))
        self.assertFalse(verify_password(PW + "x", self.hash))
        self.assertFalse(verify_password(PW, "garbage"))
        with self.assertRaises(ValueError):
            hash_password("short")
        self.assertNotEqual(hash_password(PW), self.hash)          # salted

    def test_redirect_when_logged_out(self):
        r = self.c.get(f"/w/{self.wa}", follow_redirects=False)
        self.assertEqual((r.status_code, r.headers["location"]), (303, "/login"))

    def test_login_sets_secure_cookie_and_session_hash_only(self):
        r = self.login()
        self.assertEqual(r.status_code, 303)
        cookie = r.headers["set-cookie"]
        for flag in ("HttpOnly", "Secure", "SameSite=lax"):
            self.assertIn(flag.lower(), cookie.lower())
        token = self.c.cookies.get("dg_session")
        self.assertNotIn(token, "\n".join(self.s.db.iterdump()))

    def test_login_csrf_required(self):
        self.c.get("/login")
        r = self.c.post("/login", data={"username": "alice", "password": PW, "csrf": "forged"})
        self.assertEqual(r.status_code, 403)

    def test_wrong_password_and_rate_limit(self):
        codes = [self.login(pw="wrong password!").status_code for _ in range(6)]
        self.assertEqual(codes[:5], [401] * 5)
        self.assertEqual(codes[5], 429)
        self.assertEqual(self.login().status_code, 429)             # the account is throttled for a while

    def test_logout_ends_session(self):
        self.login()
        page = self.c.get(f"/w/{self.wa}")
        self.c.post("/logout", data={"csrf": csrf_of(page.text)})
        self.assertEqual(self.s.one("SELECT COUNT(*) n FROM sessions")["n"], 0)

    def test_rate_limiter(self):
        t = [0.0]
        rl = RateLimiter(2, 10, clock=lambda: t[0])
        self.assertEqual([rl.allow("k") for _ in range(3)], [True, True, False])
        t[0] = 11
        self.assertTrue(rl.allow("k"))


class Dashboard(Base):
    def test_workspace_isolation(self):
        self.login()
        self.assertEqual(self.c.get("/", follow_redirects=False).headers["location"], f"/w/{self.wa}")
        self.assertEqual(self.c.get(f"/w/{self.wb}").status_code, 404)
        bdom = self.s.domains(self.wb)[0]["id"]
        self.assertEqual(self.c.get(f"/w/{self.wa}/d/{bdom}").status_code, 404)    # domain of another workspace
        self.assertEqual(self.c.get(f"/w/{self.wb}/d/{bdom}").status_code, 404)
        self.assertEqual(self.c.get(f"/w/{self.wb}/report").status_code, 404)
        page = self.c.get(f"/w/{self.wa}")
        r = self.c.post(f"/w/{self.wb}/d/{bdom}/delete", data={"csrf": csrf_of(page.text)})
        self.assertEqual(r.status_code, 404)
        self.assertIsNotNone(self.s.domain(bdom))

    def test_admin_sees_all_and_creates_workspace(self):
        self.login("root")
        page = self.c.get("/")
        self.assertIn("Beta", page.text)
        self.c.post("/workspaces", data={"name": "Gamma", "csrf": csrf_of(page.text)})
        self.assertIsNotNone(self.s.workspace_by_name("Gamma"))

    def test_member_cannot_create_workspace(self):
        self.login()
        page = self.c.get(f"/w/{self.wa}")
        r = self.c.post("/workspaces", data={"name": "Mine", "csrf": csrf_of(page.text)})
        self.assertEqual(r.status_code, 404)

    def test_add_domains_needs_csrf(self):
        self.login()
        r = self.c.post(f"/w/{self.wa}/domains", data={"domains": "new.com", "csrf": "x"})
        self.assertEqual(r.status_code, 403)
        page = self.c.get(f"/w/{self.wa}")
        r = self.c.post(f"/w/{self.wa}/domains", data={"domains": "new.com\nbad domain\nex.com", "csrf": csrf_of(page.text)})
        self.assertIn("Added 1, already present 1, invalid 1", r.text)
        self.assertEqual([d["name"] for d in self.s.domains(self.wa)], ["ex.com", "new.com"])

    def test_cross_site_post_without_session_csrf_fails(self):
        self.login()
        r = self.c.post(f"/w/{self.wa}/domains", data={"domains": "evil.com"})
        self.assertEqual(r.status_code, 403)

    def test_domain_page_grade_fixes_timeline_dmarc_chart(self):
        service.run_pass(self.s, probes())
        rep = parse_file((FIX / "google-example.com.xml").read_bytes()
                         .replace(b"<domain>example.com</domain><adkim>", b"<domain>ex.com</domain><adkim>")
                         .replace(b"1760313600", str(int(time.time())).encode()))
        self.s.save_report(self.wa, rep)
        self.login()
        did = self.s.domains(self.wa)[0]["id"]
        html = self.c.get(f"/w/{self.wa}").text
        self.assertRegex(html, r'class="g g[A-F]"')
        r = self.c.get(f"/w/{self.wa}/d/{did}")
        self.assertEqual(r.status_code, 200)
        self.assertIn("<svg", r.text)
        self.assertIn("192.0.2.10", r.text)
        self.assertIn("Change timeline", r.text)

    def test_security_headers_and_report(self):
        self.login()
        r = self.c.get(f"/w/{self.wa}")
        self.assertIn("default-src 'none'", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        rep = self.c.get(f"/w/{self.wa}/report")
        self.assertEqual(rep.status_code, 200)
        self.assertIn("style-src 'unsafe-inline'", rep.headers["content-security-policy"])
        self.assertNotIn("script", rep.headers["content-security-policy"])
        self.assertIn("Acme", rep.text)

    def test_escaping_of_stored_values(self):
        self.s.x("UPDATE workspaces SET name=? WHERE id=?", ("<script>alert(1)</script>", self.wa))
        self.login()
        html = self.c.get(f"/w/{self.wa}").text
        self.assertNotIn("<script>alert(1)", html)
        self.assertIn("&lt;script&gt;", html)

    def test_healthz_and_no_docs(self):
        self.assertEqual(self.c.get("/healthz").text, "ok")
        self.assertEqual(self.c.get("/docs").status_code, 404)
        self.assertEqual(self.c.get("/openapi.json").status_code, 404)


if __name__ == "__main__":
    unittest.main()
