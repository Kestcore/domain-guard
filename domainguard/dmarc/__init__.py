"""DMARC aggregate report intake: StoreSink maps reports to the workspaces that monitor the report's domain and
stores them (one transaction per report)."""
from __future__ import annotations

from .intake import StopRun

MAX_ROWS_PER_RUN = 1_000_000
MAX_ROWS_PER_MESSAGE = 200_000


class StoreSink:
    """Callable sink for intake.from_directory/from_imap.

    - Reports whose policy domain is not monitored in any workspace are dropped (counted as `unmonitored`),
      unless `default_workspace` is set (single-tenant self-host: every report goes to that workspace).
    - Dedup key: (workspace, org_name, report_id, domain).
    - Caps: MAX_ROWS_PER_MESSAGE rows per message (the message's reports are dropped as `message_row_cap`),
      MAX_ROWS_PER_RUN rows per run (StopRun: the rest waits for the next run).
    - A database error propagates, so the caller does not mark the message processed."""

    def __init__(self, store, default_workspace: int | None = None, max_rows_per_run: int = MAX_ROWS_PER_RUN,
                 max_rows_per_message: int = MAX_ROWS_PER_MESSAGE):
        self.store, self.default = store, default_workspace
        self.max_run, self.max_msg = max_rows_per_run, max_rows_per_message
        self.rows = 0
        self.stats = {"new": 0, "duplicates": 0, "unmonitored": 0, "message_row_cap": 0}

    def __call__(self, reports: list):
        n = sum(len(r["records"]) for r in reports)
        if n > self.max_msg:
            self.stats["message_row_cap"] += 1
            return
        if self.rows + n > self.max_run:
            raise StopRun()
        for rep in reports:
            wids = self.store.workspaces_for_domain(rep["domain"])
            if not wids and self.default is not None:
                wids = [self.default]
            if not wids:
                self.stats["unmonitored"] += 1
                continue
            for wid in wids:
                if self.store.save_report(wid, rep):
                    self.stats["new"] += 1
                    self.rows += len(rep["records"])
                else:
                    self.stats["duplicates"] += 1


def ingest(store, run, default_workspace: int | None = None, **sink_kw) -> dict:
    """run(sink) -> IntakeResult. Returns a summary without any report content."""
    sink = StoreSink(store, default_workspace, **sink_kw)
    res = run(sink)
    if res.forensic_dropped:
        store.bump("forensic_dropped", res.forensic_dropped)
    return {"messages": res.messages, "reports": res.reports, **sink.stats, "forensic_dropped": res.forensic_dropped,
            "poison": res.poison, "stopped_at_cap": res.stopped, "errors": dict(res.errors)}
