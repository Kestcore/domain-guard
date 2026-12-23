"""Self-hostable dashboard: FastAPI + Jinja2, server-rendered, no JavaScript.

Security: local accounts (scrypt), server-side sessions in an HttpOnly SameSite=Lax cookie (Secure unless
DOMAINGUARD_INSECURE_COOKIES=1 for plain-http local testing), CSRF token on every POST (session token, or a
double-submit cookie on the login form), login rate limit per IP and per username, a general POST rate limit,
strict security headers (CSP without inline script), workspace access checked on every request."""
from __future__ import annotations

import json
import os
import secrets
from urllib.parse import urlencode
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from .. import __version__
from ..auth import RateLimiter, authenticate, create_session, csrf_ok, end_session, load_session
from ..engine.scoring import CATALOGUE, SEVERITY_ORDER
from ..importer import parse_import
from ..report import pdf_available, render_html, render_pdf
from ..store import Store
from ..svg import dmarc_bars, score_line

HERE = Path(__file__).parent
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'"
COOKIE, LOGIN_CSRF = "dg_session", "dg_login_csrf"
CSP = ("default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; "
       "base-uri 'none'")


IMPORT_KEYS = ("added", "existing", "invalid", "over")


def import_counts(request) -> dict | None:
    """Result of a bulk add, carried as integer codes only (no free text in the URL)."""
    out = {}
    for k in IMPORT_KEYS:
        v = request.query_params.get(k)
        if v is None:
            return None
        if not v.isdigit() or len(v) > 6:
            return None
        out[k] = int(v)
    return out


def create_app(store: Store, secure_cookies: bool | None = None) -> FastAPI:
    if secure_cookies is None:
        secure_cookies = os.environ.get("DOMAINGUARD_INSECURE_COOKIES") != "1"
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    tpl = Jinja2Templates(directory=str(HERE / "templates"))
    failed_ip_user = RateLimiter(5, 300)     # failed logins per (IP, user name)
    failed_ip = RateLimiter(30, 300)         # failed logins per IP, any user name
    posts = RateLimiter(60, 60)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    def session(request: Request):
        return load_session(store, request.cookies.get(COOKIE))

    def page(request, name, ctx, status=200):
        return tpl.TemplateResponse(request, name, {"version": __version__, **ctx}, status_code=status)

    def to_login():
        return RedirectResponse("/login", status_code=303)

    def forbidden():
        return PlainTextResponse("Not found", status_code=404)

    def guard_post(request, user, csrf, token):
        if not csrf_ok(csrf, token):
            return PlainTextResponse("CSRF check failed", status_code=403)
        if not posts.allow(f"u{user['id']}"):
            return PlainTextResponse("Too many requests", status_code=429)
        return None

    @app.get("/static/app.css")
    def css():
        return Response((HERE / "static" / "app.css").read_text(), media_type="text/css")

    @app.get("/healthz")
    def healthz():
        store.one("SELECT 1")
        return PlainTextResponse("ok")

    @app.get("/login", response_class=HTMLResponse)
    def login_form(request: Request):
        tok = secrets.token_urlsafe(24)
        resp = page(request, "login.html", {"csrf": tok, "error": None})
        resp.set_cookie(LOGIN_CSRF, tok, httponly=True, samesite="strict", secure=secure_cookies, max_age=1800)
        return resp

    @app.post("/login")
    def login(request: Request, username: str = Form(..., max_length=100), password: str = Form(..., max_length=200),
              csrf: str = Form("")):
        if not csrf_ok(request.cookies.get(LOGIN_CSRF), csrf):
            return PlainTextResponse("CSRF check failed", status_code=403)
        ip, key = client_ip(request), client_ip(request) + "|" + username.lower()
        if failed_ip_user.blocked(key) or failed_ip.blocked(ip):
            return page(request, "login.html", {"csrf": csrf, "error": "Too many attempts. Wait a few minutes."}, 429)
        user = authenticate(store, username, password)
        if user is None:
            failed_ip_user.hit(key)
            failed_ip.hit(ip)
            return page(request, "login.html", {"csrf": csrf, "error": "Wrong user name or password."}, 401)
        token, _ = create_session(store, user["id"])
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(COOKIE, token, httponly=True, samesite="lax", secure=secure_cookies,
                        max_age=14 * 86400)
        resp.delete_cookie(LOGIN_CSRF)
        return resp

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        user, sc = session(request)
        if user is not None and csrf_ok(sc, csrf):
            end_session(store, request.cookies.get(COOKIE))
        resp = to_login()
        resp.delete_cookie(COOKIE)
        return resp

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        user, csrf = session(request)
        if user is None:
            return to_login()
        wss = store.user_workspaces(user)
        if len(wss) == 1:
            return RedirectResponse(f"/w/{wss[0]['id']}", status_code=303)
        return page(request, "home.html", {"user": user, "csrf": csrf, "workspaces": wss})

    @app.post("/workspaces")
    def add_workspace(request: Request, name: str = Form(..., min_length=1, max_length=80), csrf: str = Form("")):
        user, sc = session(request)
        if user is None:
            return to_login()
        bad = guard_post(request, user, sc, csrf)
        if bad:
            return bad
        if not user["is_admin"]:
            return forbidden()
        if store.workspace_by_name(name.strip()) is None:
            store.add_workspace(name.strip())
        return RedirectResponse("/", status_code=303)

    def domain_rows(wid):
        rows = []
        for d in store.domains(wid):
            last = store.last_check(d["id"])
            snap = json.loads(last["snapshot"]) if last and last["snapshot"] else None
            codes = snap["findings"] if snap else []
            sev = [CATALOGUE[c][0] for c in codes if c in CATALOGUE]
            rows.append({"id": d["id"], "name": d["name"], "grade": last["grade"] if last else None,
                         "score": last["score"] if last else None, "status": last["status"] if last else "pending",
                         "error": last["error"] if last else None, "checked": last["checked_at"] if last else None,
                         "critical": sum(s in ("critical", "high") for s in sev),
                         "warnings": sum(s in ("medium", "low") for s in sev)})
        return rows

    @app.get("/w/{wid}", response_class=HTMLResponse)
    def workspace(request: Request, wid: int):
        user, csrf = session(request)
        if user is None:
            return to_login()
        if not store.can_access(user, wid):
            return forbidden()
        return page(request, "workspace.html", {
            "user": user, "csrf": csrf, "ws": store.workspace(wid), "domains": domain_rows(wid),
            "changes": [dict(c) for c in store.changes(wid=wid, limit=30)], "pdf": pdf_available(),
            "imported": import_counts(request)})

    @app.post("/w/{wid}/domains")
    def add_domains(request: Request, wid: int, domains: str = Form("", max_length=200_000), csrf: str = Form("")):
        user, sc = session(request)
        if user is None:
            return to_login()
        bad = guard_post(request, user, sc, csrf)
        if bad:
            return bad
        if not store.can_access(user, wid):
            return forbidden()
        parsed = parse_import(domains)
        res = store.add_domains(wid, parsed["domains"], parsed["selectors"])
        q = urlencode({"added": len(res["added"]), "existing": len(res["existing"]),
                       "invalid": len(parsed["invalid"]), "over": len(res["over_limit"])})
        return RedirectResponse(f"/w/{wid}?{q}", status_code=303)

    @app.post("/w/{wid}/d/{did}/delete")
    def delete_domain(request: Request, wid: int, did: int, csrf: str = Form("")):
        user, sc = session(request)
        if user is None:
            return to_login()
        bad = guard_post(request, user, sc, csrf)
        if bad:
            return bad
        d = store.domain(did)
        if d is None or d["workspace_id"] != wid or not store.can_access(user, wid):
            return forbidden()
        store.delete_domain(did)
        return RedirectResponse(f"/w/{wid}", status_code=303)

    @app.get("/w/{wid}/d/{did}", response_class=HTMLResponse)
    def domain_detail(request: Request, wid: int, did: int):
        user, csrf = session(request)
        if user is None:
            return to_login()
        d = store.domain(did)
        if d is None or d["workspace_id"] != wid or not store.can_access(user, wid):
            return forbidden()
        last = store.last_check(did)
        result = json.loads(last["result"]) if last and last["result"] else None
        findings = sorted(result.get("findings", []) if result else [],
                          key=lambda f: SEVERITY_ORDER.index(f["severity"]))
        hist = [r["score"] for r in reversed(store.recent_checks(did, 60)) if r["score"] is not None]
        return page(request, "domain.html", {
            "user": user, "csrf": csrf, "ws": store.workspace(wid), "d": d, "last": last, "result": result,
            "findings": findings, "fixes": (result or {}).get("fixes", []),
            "changes": [dict(c) for c in store.changes(did=did, limit=100)],
            "score_svg": score_line(hist), "dmarc_svg": dmarc_bars(store.dmarc_daily(wid, d["name"], 30)),
            "sources": store.dmarc_sources(wid, d["name"], 30)})

    @app.get("/w/{wid}/report")
    def report(request: Request, wid: int, format: str = "html"):
        user, _ = session(request)
        if user is None:
            return to_login()
        if not store.can_access(user, wid):
            return forbidden()
        html = render_html(store, wid)
        if format == "pdf":
            if not pdf_available():
                return PlainTextResponse("PDF output needs WeasyPrint; use the HTML report and print it.", 501)
            return Response(render_pdf(html), media_type="application/pdf",
                            headers={"Content-Disposition": 'attachment; filename="report.pdf"'})
        return HTMLResponse(html, headers={"Content-Security-Policy": REPORT_CSP})

    return app
