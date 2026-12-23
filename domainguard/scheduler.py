"""A simple scheduler loop: checks every `interval_hours`, DMARC intake every `dmarc_interval_minutes`, alert
delivery after each step. One instance per database (an exclusive lock file next to the database). Instead of
the loop you can run `domainguard run-once` from cron."""
from __future__ import annotations

import fcntl
import logging
import time

from . import alerts, service
from .dmarc import ingest
from .dmarc.intake import from_directory, from_imap
from .runner import live_probes
from .store import Store

log = logging.getLogger("domainguard")


class AlreadyRunning(RuntimeError):
    pass


def lock(db_path: str):
    fh = open(db_path + ".lock", "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        raise AlreadyRunning("Another domain-guard scheduler is using this database.")
    return fh


def default_workspace(store: Store, cfg) -> int | None:
    if not getattr(cfg, "dmarc_default_workspace", None):
        return None
    w = store.workspace_by_name(cfg.dmarc_default_workspace)
    if w is None:
        raise RuntimeError("[dmarc] default_workspace does not exist.")
    return w["id"]


def dmarc_step(store: Store, cfg) -> dict | None:
    out = None
    dw = default_workspace(store, cfg)
    if cfg.dmarc_dir:
        out = ingest(store, lambda sink: from_directory(cfg.dmarc_dir, sink), dw)
    if cfg.imap:
        out = ingest(store, lambda sink: from_imap(cfg.imap, sink), dw)
    return out


def run_once(store: Store, cfg, probes=None, senders=None, dry_run=False, do_checks=True, do_dmarc=True) -> dict:
    summary = {}
    if do_dmarc:
        try:
            summary["dmarc"] = dmarc_step(store, cfg)
        except Exception as e:        # never let a mailbox problem stop the checks; no message text (may hold host names/users)
            summary["dmarc_error"] = type(e).__name__
    if do_checks:
        res = service.run_pass(store, probes or live_probes(cfg.checks), cfg.checks)
        summary["checked"] = len(res)
        summary["errors"] = sum(r["status"] != "ok" for r in res)
    summary["alerts"] = alerts.deliver(store, senders or alerts.Senders(cfg.smtp), dry_run=dry_run)
    return summary


def loop(cfg, dry_run=False, sleep=time.sleep, clock=time.time, max_iterations=None):
    fh = lock(cfg.db)
    try:
        store = Store(cfg.db)
        next_check = next_dmarc = 0.0
        i = 0
        while max_iterations is None or i < max_iterations:
            i += 1
            now = clock()
            do_c, do_d = now >= next_check, now >= next_dmarc
            if do_c or do_d:
                s = run_once(store, cfg, dry_run=dry_run, do_checks=do_c, do_dmarc=do_d)
                log.info("pass: %s", {k: v for k, v in s.items() if k != "alerts"})
                if do_c:
                    next_check = now + cfg.interval_hours * 3600
                if do_d:
                    next_dmarc = now + cfg.dmarc_interval_minutes * 60
            sleep(min(60.0, max(1.0, min(next_check, next_dmarc) - clock())))
    finally:
        fh.close()
