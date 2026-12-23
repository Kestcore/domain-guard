"""SQLite storage: workspaces, users, domains, check history, changes, alert outbox, DMARC reports.
One file, WAL mode, foreign keys on. All SQL is parameterised."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS workspaces (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, brand_name TEXT, brand_color TEXT DEFAULT '#1f6feb',
  max_domains INTEGER, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, pw_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0,
  created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, PRIMARY KEY (user_id, workspace_id));
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS domains (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  name TEXT NOT NULL, dkim_selectors TEXT NOT NULL DEFAULT '[]', active INTEGER NOT NULL DEFAULT 1,
  added TEXT NOT NULL, UNIQUE (workspace_id, name));
CREATE TABLE IF NOT EXISTS checks (
  id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  checked_at TEXT NOT NULL, status TEXT NOT NULL, score INTEGER, grade TEXT, error TEXT,
  snapshot TEXT, result TEXT);
CREATE INDEX IF NOT EXISTS checks_domain ON checks(domain_id, id);
CREATE TABLE IF NOT EXISTS changes (
  id INTEGER PRIMARY KEY, domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
  at TEXT NOT NULL, kind TEXT NOT NULL, field TEXT, severity TEXT NOT NULL, message TEXT NOT NULL,
  before TEXT, after TEXT);
CREATE INDEX IF NOT EXISTS changes_domain ON changes(domain_id, id);
CREATE TABLE IF NOT EXISTS channels (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, config TEXT NOT NULL, min_level TEXT NOT NULL DEFAULT 'warning');
CREATE TABLE IF NOT EXISTS outbox (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  created TEXT NOT NULL, level TEXT NOT NULL, payload TEXT NOT NULL, delivered TEXT, attempts INTEGER DEFAULT 0,
  last_error TEXT);
CREATE TABLE IF NOT EXISTS dmarc_reports (
  id INTEGER PRIMARY KEY, workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  org_name TEXT NOT NULL, report_id TEXT NOT NULL, domain TEXT NOT NULL,
  begin INTEGER NOT NULL, end INTEGER NOT NULL, day TEXT NOT NULL, policy TEXT NOT NULL, received TEXT NOT NULL,
  UNIQUE (workspace_id, org_name, report_id, domain));
CREATE TABLE IF NOT EXISTS dmarc_rows (
  report_id INTEGER NOT NULL REFERENCES dmarc_reports(id) ON DELETE CASCADE,
  workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE, domain TEXT NOT NULL, day TEXT NOT NULL,
  source_ip TEXT NOT NULL, count INTEGER NOT NULL, disposition TEXT, header_from TEXT,
  dkim_aligned INTEGER NOT NULL, spf_aligned INTEGER NOT NULL, dmarc_pass INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS dmarc_rows_ws_domain_day ON dmarc_rows(workspace_id, domain, day);
CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
"""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode = WAL")
        self.db.executescript(SCHEMA)

    def q(self, sql, args=()):
        return self.db.execute(sql, args).fetchall()

    def one(self, sql, args=()):
        return self.db.execute(sql, args).fetchone()

    def x(self, sql, args=()):
        return self.db.execute(sql, args)

    # ---------------------------------------------------------------- workspaces / users
    def add_workspace(self, name: str, brand_name: str | None = None, max_domains: int | None = None) -> int:
        cur = self.x("INSERT INTO workspaces(name, brand_name, max_domains, created) VALUES (?,?,?,?)",
                     (name, brand_name or name, max_domains, iso(utcnow())))
        return cur.lastrowid

    def workspace(self, wid: int):
        return self.one("SELECT * FROM workspaces WHERE id=?", (wid,))

    def workspace_by_name(self, name: str):
        return self.one("SELECT * FROM workspaces WHERE name=?", (name,))

    def add_user(self, username: str, pw_hash: str, is_admin: bool = False) -> int:
        return self.x("INSERT INTO users(username, pw_hash, is_admin, created) VALUES (?,?,?,?)",
                      (username, pw_hash, int(is_admin), iso(utcnow()))).lastrowid

    def add_member(self, user_id: int, workspace_id: int):
        self.x("INSERT OR IGNORE INTO memberships VALUES (?,?)", (user_id, workspace_id))

    def user_workspaces(self, user) -> list:
        if user["is_admin"]:
            return self.q("SELECT * FROM workspaces ORDER BY name")
        return self.q("SELECT w.* FROM workspaces w JOIN memberships m ON m.workspace_id=w.id WHERE m.user_id=? "
                      "ORDER BY w.name", (user["id"],))

    def can_access(self, user, wid: int) -> bool:
        if user["is_admin"]:
            return self.workspace(wid) is not None
        return self.one("SELECT 1 FROM memberships WHERE user_id=? AND workspace_id=?", (user["id"], wid)) is not None

    # ---------------------------------------------------------------- domains
    def add_domains(self, wid: int, names: list, selectors: dict | None = None) -> dict:
        """-> {'added': [...], 'existing': [...], 'over_limit': [...]}"""
        ws = self.workspace(wid)
        out = {"added": [], "existing": [], "over_limit": []}
        count = self.one("SELECT COUNT(*) c FROM domains WHERE workspace_id=?", (wid,))["c"]
        for n in names:
            if self.one("SELECT 1 FROM domains WHERE workspace_id=? AND name=?", (wid, n)):
                out["existing"].append(n)
                continue
            if ws["max_domains"] is not None and count >= ws["max_domains"]:
                out["over_limit"].append(n)
                continue
            sels = json.dumps((selectors or {}).get(n) or [])
            self.x("INSERT INTO domains(workspace_id, name, dkim_selectors, added) VALUES (?,?,?,?)",
                   (wid, n, sels, iso(utcnow())))
            out["added"].append(n)
            count += 1
        return out

    def domains(self, wid: int | None = None, active_only: bool = True) -> list:
        sql = "SELECT * FROM domains WHERE 1=1" + (" AND active=1" if active_only else "")
        args = ()
        if wid is not None:
            sql += " AND workspace_id=?"
            args = (wid,)
        return self.q(sql + " ORDER BY name", args)

    def domain(self, did: int):
        return self.one("SELECT * FROM domains WHERE id=?", (did,))

    def delete_domain(self, did: int):
        self.x("DELETE FROM domains WHERE id=?", (did,))

    # ---------------------------------------------------------------- checks / changes
    def last_check(self, did: int, ok_only: bool = False):
        sql = "SELECT * FROM checks WHERE domain_id=?" + (" AND status='ok'" if ok_only else "")
        return self.one(sql + " ORDER BY id DESC LIMIT 1", (did,))

    def recent_checks(self, did: int, n: int = 2) -> list:
        return self.q("SELECT * FROM checks WHERE domain_id=? ORDER BY id DESC LIMIT ?", (did, n))

    def save_check(self, did: int, result: dict, snap: dict | None, keep: int = 400):
        self.x("INSERT INTO checks(domain_id, checked_at, status, score, grade, error, snapshot, result) "
               "VALUES (?,?,?,?,?,?,?,?)",
               (did, result["checkedAt"], result["status"], result.get("score"), result.get("grade"),
                result.get("error"), json.dumps(snap) if snap else None, json.dumps(result, default=str)))
        # keep the full result only on the latest few rows; history keeps snapshots (small)
        self.x("UPDATE checks SET result=NULL WHERE domain_id=? AND id NOT IN "
               "(SELECT id FROM checks WHERE domain_id=? ORDER BY id DESC LIMIT 5)", (did, did))
        self.x("DELETE FROM checks WHERE domain_id=? AND id NOT IN "
               "(SELECT id FROM checks WHERE domain_id=? ORDER BY id DESC LIMIT ?)", (did, did, keep))

    def save_changes(self, did: int, at: str, changes: list):
        for c in changes:
            self.x("INSERT INTO changes(domain_id, at, kind, field, severity, message, before, after) "
                   "VALUES (?,?,?,?,?,?,?,?)",
                   (did, at, c["kind"], c.get("field"), c["severity"], c["message"],
                    json.dumps(c.get("before")), json.dumps(c.get("after"))))

    def changes(self, did: int | None = None, wid: int | None = None, since: str | None = None, limit: int = 200):
        sql = "SELECT c.*, d.name domain FROM changes c JOIN domains d ON d.id=c.domain_id WHERE 1=1"
        args = []
        if did is not None:
            sql += " AND c.domain_id=?"
            args.append(did)
        if wid is not None:
            sql += " AND d.workspace_id=?"
            args.append(wid)
        if since:
            sql += " AND c.at>=?"
            args.append(since)
        return self.q(sql + " ORDER BY c.id DESC LIMIT ?", (*args, limit))

    # ---------------------------------------------------------------- alerts
    def add_channel(self, wid: int, kind: str, config: dict, min_level: str = "warning") -> int:
        return self.x("INSERT INTO channels(workspace_id, kind, config, min_level) VALUES (?,?,?,?)",
                      (wid, kind, json.dumps(config), min_level)).lastrowid

    def channels(self, wid: int) -> list:
        return self.q("SELECT * FROM channels WHERE workspace_id=?", (wid,))

    def enqueue(self, wid: int, level: str, payload: dict):
        self.x("INSERT INTO outbox(workspace_id, created, level, payload) VALUES (?,?,?,?)",
               (wid, iso(utcnow()), level, json.dumps(payload, default=str)))

    def pending_alerts(self, max_attempts: int = 5) -> list:
        return self.q("SELECT * FROM outbox WHERE delivered IS NULL AND attempts<? ORDER BY id", (max_attempts,))

    # ---------------------------------------------------------------- DMARC
    def workspaces_for_domain(self, domain: str) -> list:
        """Workspaces that monitor `domain` (active or not). Reports for unmonitored domains are dropped."""
        return [r["workspace_id"] for r in self.q("SELECT DISTINCT workspace_id FROM domains WHERE name=?", (domain,))]

    def save_report(self, wid: int, rep: dict) -> bool:
        """One transaction per report. -> False when (workspace, org_name, report_id, domain) is already stored."""
        self.x("BEGIN IMMEDIATE")
        try:
            try:
                cur = self.x("INSERT INTO dmarc_reports(workspace_id, org_name, report_id, domain, begin, end, day, "
                             "policy, received) VALUES (?,?,?,?,?,?,?,?,?)",
                             (wid, rep["org_name"], rep["report_id"], rep["domain"], rep["begin"], rep["end"],
                              rep["day"], json.dumps(rep["policy"]), iso(utcnow())))
            except sqlite3.IntegrityError:
                self.x("ROLLBACK")
                return False
            pk = cur.lastrowid
            self.db.executemany(
                "INSERT INTO dmarc_rows(report_id, workspace_id, domain, day, source_ip, count, disposition, header_from,"
                " dkim_aligned, spf_aligned, dmarc_pass) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                [(pk, wid, rep["domain"], rep["day"], r["source_ip"], r["count"], r["disposition"], r["header_from"],
                  int(r["dkim_aligned"]), int(r["spf_aligned"]), int(r["dmarc_pass"])) for r in rep["records"]])
            self.x("COMMIT")
            return True
        except BaseException:
            self.x("ROLLBACK")
            raise

    def bump(self, name: str, by: int = 1):
        self.x("INSERT INTO counters(name, value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=value+?",
               (name, by, by))

    def counter(self, name: str) -> int:
        r = self.one("SELECT value FROM counters WHERE name=?", (name,))
        return r["value"] if r else 0

    def dmarc_daily(self, wid: int, domain: str, days: int = 30, today: datetime | None = None) -> list:
        since = ((today or utcnow()) - timedelta(days=days - 1)).date().isoformat()
        return [dict(r) for r in self.q(
            "SELECT day, SUM(count) total, SUM(count*dmarc_pass) pass, SUM(count*(1-dmarc_pass)) fail,"
            " SUM(count*dkim_aligned) dkim_aligned, SUM(count*spf_aligned) spf_aligned,"
            " SUM(CASE WHEN disposition IN ('quarantine','reject') THEN count ELSE 0 END) enforced,"
            " COUNT(DISTINCT source_ip) sources FROM dmarc_rows WHERE workspace_id=? AND domain=? AND day>=?"
            " GROUP BY day ORDER BY day", (wid, domain, since))]

    def dmarc_sources(self, wid: int, domain: str, days: int = 30, today: datetime | None = None, limit: int = 50) -> list:
        since = ((today or utcnow()) - timedelta(days=days - 1)).date().isoformat()
        return [dict(r) for r in self.q(
            "SELECT source_ip, SUM(count) total, SUM(count*dmarc_pass) pass, SUM(count*dkim_aligned) dkim_aligned,"
            " SUM(count*spf_aligned) spf_aligned FROM dmarc_rows WHERE workspace_id=? AND domain=? AND day>=?"
            " GROUP BY source_ip ORDER BY total DESC LIMIT ?", (wid, domain, since, limit))]
