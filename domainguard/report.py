"""White-label weekly report per workspace: HTML (print-friendly CSS, "Save as PDF" in any browser).
PDF is produced only when WeasyPrint and its system libraries (Pango) are installed: it is optional because it
is not a light dependency (see README "Dependency decisions")."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from jinja2 import Environment, PackageLoader, select_autoescape

from .engine.scoring import CATALOGUE, SEVERITY_ORDER
from .store import Store, iso
from .svg import dmarc_bars

COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_env = Environment(loader=PackageLoader("domainguard", "web/templates"), autoescape=select_autoescape(["html"]))


def report_data(store: Store, wid: int, now: datetime | None = None, days: int = 7) -> dict:
    now = now or datetime.now(timezone.utc)
    ws = store.workspace(wid)
    since = iso(now - timedelta(days=days))
    rows = []
    for d in store.domains(wid):
        last = store.last_check(d["id"], ok_only=True)
        findings = []
        if last and last["snapshot"]:
            codes = json.loads(last["snapshot"])["findings"]
            findings = sorted(({"code": c, "severity": CATALOGUE[c][0], "title": CATALOGUE[c][2]}
                               for c in codes if c in CATALOGUE), key=lambda f: SEVERITY_ORDER.index(f["severity"]))
        daily = store.dmarc_daily(wid, d["name"], days, now)
        total = sum(x["total"] or 0 for x in daily)
        passed = sum(x["pass"] or 0 for x in daily)
        rows.append({"name": d["name"], "grade": last["grade"] if last else None,
                     "score": last["score"] if last else None,
                     "issues": [f for f in findings if f["severity"] in ("critical", "high", "medium")],
                     "dmarc_total": total, "dmarc_pass_pct": round(100 * passed / total, 1) if total else None,
                     "chart": dmarc_bars(daily, 480, 120) if total else ""})
    color = ws["brand_color"] if ws["brand_color"] and COLOR_RE.match(ws["brand_color"]) else "#1f6feb"
    return {"brand": ws["brand_name"] or ws["name"], "color": color, "since": since[:10], "until": iso(now)[:10],
            "domains": rows, "changes": [dict(c) for c in store.changes(wid=wid, since=since, limit=500)]}


def render_html(store: Store, wid: int, now: datetime | None = None) -> str:
    return _env.get_template("report.html").render(**report_data(store, wid, now))


def pdf_available() -> bool:
    try:
        import weasyprint  # noqa: F401
        return True
    except (ImportError, OSError):
        return False


def render_pdf(html: str) -> bytes:
    import weasyprint
    # base_url None + no url_fetcher access: the report has no external resources (inline SVG/CSS only)
    return weasyprint.HTML(string=html, url_fetcher=_no_fetch).write_pdf()


def _no_fetch(url, *a, **kw):
    raise ValueError("external resources are disabled in reports")
