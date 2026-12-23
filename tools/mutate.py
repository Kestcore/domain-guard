"""Mutation check for the DMARC alignment maths, the daily DMARC summary SQL and change detection.
Each mutant is applied to a COPY of the project in a temporary directory (the source tree is never modified);
the targeted tests must fail for the mutant to count as killed. Run: nice -n 10 python3 tools/mutate.py"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ["tests/test_dmarc.py", "tests/test_service.py", "tests/test_security_review.py", "tests/test_web.py",
         "tests/engine/test_review2.py"]

MUTANTS = [
    # --- DMARC alignment (domainguard/dmarc/parser.py)
    ("domainguard/dmarc/parser.py", 'if mode == "s":\n        return a == f', 'if mode == "r":\n        return a == f'),
    ("domainguard/dmarc/parser.py", "return a == f\n", "return org_domain(a) == org_domain(f)\n"),
    ("domainguard/dmarc/parser.py", "return org_domain(a) == org_domain(f)\n\n\ndef evaluate",
     "return a.endswith(f) or f.endswith(a)\n\n\ndef evaluate"),
    ("domainguard/dmarc/parser.py", "if not a or not f:\n        return False", "if not a or not f:\n        return True"),
    ("domainguard/dmarc/parser.py", 'd["result"] == "pass" and aligned', 'd["result"] != "fail" and aligned'),
    ("domainguard/dmarc/parser.py", "dkim_ok = any(", "dkim_ok = all("),
    ("domainguard/dmarc/parser.py", 'if s["scope"] not in (None, "mfrom"):', 'if s["scope"] not in (None, "mfrom", "helo"):'),
    ("domainguard/dmarc/parser.py", 'dom = s["domain"] or rec["envelope_from"]', 'dom = s["domain"] or rec["header_from"]'),
    ("domainguard/dmarc/parser.py", 'if s["result"] == "pass" and aligned(dom, hf, aspf)', 'if s["result"] in ("pass", "softfail") and aligned(dom, hf, aspf)'),
    ("domainguard/dmarc/parser.py", "aligned(dom, hf, aspf)", "aligned(dom, hf, adkim)"),
    ("domainguard/dmarc/parser.py", 'aligned(d["domain"], hf, adkim)', 'aligned(d["domain"], hf, aspf)'),
    ("domainguard/dmarc/parser.py", '"dmarc_pass": dkim_ok or spf_ok', '"dmarc_pass": dkim_ok and spf_ok'),
    ("domainguard/dmarc/parser.py", '"dmarc_pass": dkim_ok or spf_ok', '"dmarc_pass": dkim_ok'),
    ("domainguard/dmarc/parser.py", 'return "s" if (v or "").strip().lower() == "s" else "r"', 'return "r"'),
    ("domainguard/dmarc/parser.py", '_int(row, "count", 0, 0, 2 ** 31)', '_int(row, "count", 1, -2 ** 31, 2 ** 31)'),
    ("domainguard/dmarc/parser.py", "datetime.fromtimestamp(begin, timezone.utc)", "datetime.fromtimestamp(end, timezone.utc)"),
    ("domainguard/dmarc/parser.py", "forbid_dtd=True", "forbid_dtd=False"),
    ("domainguard/dmarc/parser.py", "if i >= MAX_RECORDS:", "if i > MAX_RECORDS + 1:"),
    # --- DMARC summaries (domainguard/store.py)
    ("domainguard/store.py", "SUM(count*dmarc_pass) pass, SUM(count*(1-dmarc_pass)) fail",
     "SUM(dmarc_pass) pass, SUM(count*(1-dmarc_pass)) fail"),
    ("domainguard/store.py", '" SUM(count*dkim_aligned) dkim_aligned, SUM(count*spf_aligned) spf_aligned,"',
     '" SUM(count*spf_aligned) dkim_aligned, SUM(count*spf_aligned) spf_aligned,"'),
    ("domainguard/store.py", "SUM(count*dmarc_pass) pass, SUM(count*dkim_aligned) dkim_aligned,\"",
     "SUM(count) pass, SUM(count*dkim_aligned) dkim_aligned,\""),
    ("domainguard/store.py", "WHEN disposition IN ('quarantine','reject')", "WHEN disposition IN ('reject')"),
    ("domainguard/store.py", "timedelta(days=days - 1)).date().isoformat()\n        return [dict(r) for r in self.q(\n            \"SELECT day",
     "timedelta(days=days + 1000)).date().isoformat()\n        return [dict(r) for r in self.q(\n            \"SELECT day"),
    ("domainguard/store.py", 'self.x("ROLLBACK")\n                return False', 'self.x("ROLLBACK")\n                return True'),
    # --- change detection (domainguard/engine/monitor.py, domainguard/service.py)
    ("domainguard/engine/monitor.py", "if not prev:\n        return []", "if not prev:\n        prev = {}"),
    ("domainguard/engine/monitor.py", "for code in sorted(cf - pf):", "for code in sorted(pf - cf):"),
    ("domainguard/engine/monitor.py", 'if prev.get(field) is not None and cur.get(field) is not None and prev.get(field) != cur.get(field)',
     'if prev.get(field) != cur.get(field)'),
    ("domainguard/engine/monitor.py", '("mx", "high", "Mail servers (MX) changed")', '("mx", "low", "Mail servers (MX) changed")'),
    ("domainguard/engine/monitor.py", "DMARC_STRENGTH[cp] < DMARC_STRENGTH[pp]", "DMARC_STRENGTH[cp] <= DMARC_STRENGTH[pp]"),
    ("domainguard/engine/monitor.py", "pp in DMARC_STRENGTH and not dmarc_unknown", "pp in DMARC_STRENGTH"),
    ("domainguard/engine/monitor.py", 'cur["dmarcPct"] < prev["dmarcPct"]', 'cur["dmarcPct"] != prev["dmarcPct"]'),
    ("domainguard/engine/monitor.py", 'SPF_ALL_STRENGTH.get(cur.get("spfAll"), 1) < SPF_ALL_STRENGTH', 'SPF_ALL_STRENGTH.get(cur.get("spfAll"), 1) > SPF_ALL_STRENGTH'),
    ("domainguard/engine/monitor.py", 'cur.get("dnssecDs") is False', 'not cur.get("dnssecDs")'),
    ("domainguard/engine/monitor.py", 'prev["score"] - cur["score"] >= 5', 'prev["score"] - cur["score"] > 5'),
    ("domainguard/engine/monitor.py", 'not cur.get("pending") and not cur.get("unknown")', 'not cur.get("pending")'),
    ("domainguard/engine/monitor.py", 'cur["tlsValidTo"] > prev["tlsValidTo"]', 'cur["tlsValidTo"] != prev["tlsValidTo"]'),
    ("domainguard/engine/monitor.py", "confirmed = net & (prevf | prevp)", "confirmed = net"),
    ("domainguard/engine/monitor.py", "return sorted(out, key=lambda c: SEVERITY_ORDER.index(c[\"severity\"]))", "return out"),
    ("domainguard/service.py", 'if len(recent) == CHECK_FAILED_RUNS - 1 and all(s == "error" for s in recent):',
     'if all(s == "error" for s in recent):'),
    ("domainguard/service.py", 'if before != "error":', 'if True:'),
    ("domainguard/service.py", 'last_ok = store.last_check(dom["id"], ok_only=True)', 'last_ok = store.last_check(dom["id"])'),
    ("domainguard/service.py", 'if r["level"] in ("warning", "critical"):', 'if r["level"] in ("critical",):'),
    # --- security review 2026-10-14 (REVIEW.md); one or more per fix
    ("domainguard/dmarc/intake.py", "    except Exception:                       # poison input", "    except ReportError:                       # poison input"),
    ("domainguard/dmarc/intake.py", "if seen > MAX_PARTS or depth > MAX_DEPTH:", "if seen > MAX_PARTS:"),
    ("domainguard/dmarc/intake.py", "if seen > MAX_PARTS or depth > MAX_DEPTH:", "if depth > MAX_DEPTH:"),
    ("domainguard/dmarc/intake.py", "                    sink(reps)                 # raises on storage failure: message stays unseen\n",
     "                    _done(conn, uid, cfg.processed_folder, caps); sink(reps)\n"),
    ("domainguard/dmarc/intake.py", "            if status == \"poison\":\n                _done(conn, uid, cfg.quarantine_folder, caps)\n",
     "            if status == \"poison\":\n"),
    ("domainguard/dmarc/intake.py", "ssl_context=ssl.create_default_context()", "ssl_context=ssl._create_unverified_context()"),
    ("domainguard/store.py", "WHERE workspace_id=? AND domain=? AND day>=?\"\n            \" GROUP BY day",
     "WHERE (workspace_id=? OR 1) AND domain=? AND day>=?\"\n            \" GROUP BY day"),
    ("domainguard/store.py", "WHERE workspace_id=? AND domain=? AND day>=?\"\n            \" GROUP BY source_ip",
     "WHERE (workspace_id=? OR 1) AND domain=? AND day>=?\"\n            \" GROUP BY source_ip"),
    ("domainguard/dmarc/__init__.py", 'wids = self.store.workspaces_for_domain(rep["domain"])',
     'wids = self.store.workspaces_for_domain(rep["domain"]) or [1]'),
    ("domainguard/store.py", "UNIQUE (workspace_id, org_name, report_id, domain)", "UNIQUE (workspace_id, org_name, report_id)"),
    ("domainguard/dmarc/__init__.py", "if n > self.max_msg:", "if n > self.max_msg * 1000:"),
    ("domainguard/dmarc/__init__.py", "            raise StopRun()", "            pass"),
    ("domainguard/dmarc/intake.py", '    if typ != "OK":\n        return False\n', ""),
    ("domainguard/dmarc/intake.py", 'if "UIDPLUS" in caps:', "if True:"),
    ("domainguard/dmarc/intake.py", 'if "MOVE" in caps:', "if False:"),
    ("domainguard/web/app.py", "if failed_ip_user.blocked(key) or failed_ip.blocked(ip):",
     "if not failed_ip_user.allow(key) or failed_ip.blocked(ip):"),
    ("domainguard/web/app.py", 'client_ip(request) + "|" + username.lower()', "client_ip(request)"),
    ("domainguard/store.py", 'self.x("BEGIN IMMEDIATE")', 'self.x("SELECT 1")'),
    ("domainguard/web/templates/workspace.html", "{% if imported %}<p",
     "{% if request.query_params.msg %}<p>{{ request.query_params.msg }}</p>{% endif %}{% if imported %}<p"),
    ("domainguard/auth.py", "if len(self.hits) > self.MAX_KEYS:\n            keep", "if False:\n            keep"),
    ("domainguard/dmarc/parser.py", "from ..psl import org_domain\n", "from ..engine.checks import registered_domain as org_domain\n"),
    ("domainguard/dmarc/intake.py", "in FORENSIC_TYPES for p in parts)", "in FORENSIC_TYPES for p in parts[:50])"),
    ("domainguard/dmarc/intake.py", "        if part.is_multipart():\n            payload",
     "        if part.is_multipart() and not part.get_content_type().startswith(\"message/\"):\n            payload"),
]


def run_tests(root: Path) -> bool:
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *TESTS], cwd=root,
                       capture_output=True, text=True, timeout=600)
    return r.returncode == 0


def main():
    killed, survivors = 0, []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "proj"
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("*.sqlite3*", "__pycache__", ".pytest_cache"))
        assert run_tests(work), "tests fail without mutation"
        for i, (rel, old, new) in enumerate(MUTANTS, 1):
            path = work / rel
            src = (ROOT / rel).read_text()
            if src.count(old) != 1:
                print(f"#{i} {rel}: pattern found {src.count(old)} times -- fix the mutant")
                survivors.append(i)
                continue
            path.write_text(src.replace(old, new))
            try:
                ok = run_tests(work)
            finally:
                path.write_text(src)
            if ok:
                survivors.append(i)
                print(f"#{i} SURVIVED {rel}: {old[:60]!r} -> {new[:60]!r}")
            else:
                killed += 1
    print(f"mutants: {len(MUTANTS)}, killed: {killed}, survived: {len(survivors)} {survivors}")
    return 0 if not survivors else 1


if __name__ == "__main__":
    sys.exit(main())
