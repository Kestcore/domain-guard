"""One monitoring pass: check every active domain (one at a time), store the result, diff against the previous
snapshot (engine/monitor.py: unknowns carried forward, network findings confirmed on the second run), store the
changes and queue alerts. Nothing is sent here; alerts.deliver() sends the outbox."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from .engine.monitor import alert_level, diff, snapshot
from .runner import DEFAULT_CFG, Probes, safe_check
from .store import Store

LEVELS = ("none", "info", "warning", "critical")
CHECK_FAILED_RUNS = 2       # consecutive failed checks before a 'check_failed' change is raised


def failure_change(prev_rows: list, result: dict) -> list:
    """A domain that cannot be checked twice in a row (NXDOMAIN, resolver down) raises one change, once."""
    if result["status"] == "ok":
        return []
    recent = [r["status"] for r in prev_rows[:CHECK_FAILED_RUNS - 1]]
    if len(recent) == CHECK_FAILED_RUNS - 1 and all(s == "error" for s in recent):
        before = prev_rows[CHECK_FAILED_RUNS - 1]["status"] if len(prev_rows) >= CHECK_FAILED_RUNS else "ok"
        if before != "error":
            return [{"kind": "check_failed", "field": "status", "before": "ok", "after": result["error"],
                     "severity": "high", "message": f"Domain could not be checked ({result['error']})"}]
    return []


def check_one(store: Store, probes: Probes, dom, cfg: dict, now: datetime, rdap_cache: dict) -> dict:
    c = dict(cfg, dkimSelectors=json.loads(dom["dkim_selectors"] or "[]") or cfg.get("dkimSelectors", []))
    prev_rows = store.recent_checks(dom["id"], CHECK_FAILED_RUNS)
    result = safe_check(probes, dom["name"], c, now, rdap_cache)
    if result["status"] == "ok":
        last_ok = store.last_check(dom["id"], ok_only=True)
        prev = json.loads(last_ok["snapshot"]) if last_ok and last_ok["snapshot"] else None
        snap = snapshot(result, prev)
        changes = diff(prev, snap)
    else:
        snap, changes = None, failure_change(prev_rows, result)
    store.save_check(dom["id"], result, snap)
    store.save_changes(dom["id"], result["checkedAt"], changes)
    return {"domain": dom["name"], "domain_id": dom["id"], "workspace_id": dom["workspace_id"],
            "status": result["status"], "grade": result.get("grade"), "score": result.get("score"),
            "error": result.get("error"), "changes": changes, "level": alert_level(changes)}


def run_pass(store: Store, probes: Probes, cfg: dict | None = None, now: datetime | None = None,
             workspace_id: int | None = None, domain: str | None = None) -> list:
    cfg = dict(DEFAULT_CFG, **(cfg or {}))
    now = now or datetime.now(timezone.utc)
    rdap_cache: dict = {}
    out = []
    for dom in store.domains(workspace_id):
        if domain and dom["name"] != domain:
            continue
        out.append(check_one(store, probes, dom, cfg, now, rdap_cache))
    queue_alerts(store, out)
    return out


def queue_alerts(store: Store, results: list) -> None:
    """One outbox entry per workspace per pass, holding every domain with warning/critical changes."""
    by_ws: dict = {}
    for r in results:
        if r["level"] in ("warning", "critical"):
            by_ws.setdefault(r["workspace_id"], []).append(r)
    for wid, rows in by_ws.items():
        level = "critical" if any(r["level"] == "critical" for r in rows) else "warning"
        store.enqueue(wid, level, {"level": level, "domains": [
            {"domain": r["domain"], "grade": r["grade"], "level": r["level"],
             "changes": [{k: c[k] for k in ("kind", "field", "severity", "message")} for c in r["changes"]]}
            for r in rows]})
