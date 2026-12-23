"""Command line: `domainguard <command>`. Run `domainguard -h`."""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys

from . import __version__, alerts, config, service
from .auth import hash_password
from .dmarc import ingest
from .dmarc.intake import from_directory, from_imap
from .importer import parse_import
from .report import pdf_available, render_html, render_pdf
from .runner import live_probes
from .store import Store

CHANNEL_KINDS = ("email", "slack", "webhook")


def _ws(store, name):
    w = store.workspace_by_name(name)
    if w is None:
        sys.exit(f"No workspace named {name!r}. Create it with: domainguard workspace-add {name}")
    return w


def _password(args):
    pw = os.environ.get("DOMAINGUARD_NEW_PASSWORD")
    if not pw:
        pw = getpass.getpass("Password (min 12 characters): ")
        if pw != getpass.getpass("Repeat: "):
            sys.exit("Passwords differ.")
    return pw


def build_parser():
    p = argparse.ArgumentParser(prog="domainguard", description="Domain and email-authentication health monitor.")
    p.add_argument("--config", help="TOML config file (or DOMAINGUARD_CONFIG)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db")
    s = sub.add_parser("workspace-add"); s.add_argument("name"); s.add_argument("--brand"); s.add_argument("--color")
    s.add_argument("--max-domains", type=int)
    s = sub.add_parser("user-add", help="password from DOMAINGUARD_NEW_PASSWORD or a prompt")
    s.add_argument("username"); s.add_argument("--admin", action="store_true"); s.add_argument("--workspace", action="append", default=[])
    s = sub.add_parser("import"); s.add_argument("file"); s.add_argument("--workspace", required=True)
    s = sub.add_parser("list"); s.add_argument("--workspace")
    s = sub.add_parser("check"); s.add_argument("--workspace"); s.add_argument("--domain")
    s.add_argument("--json", action="store_true")
    s = sub.add_parser("channel-add", help="secrets are given as environment variable NAMES")
    s.add_argument("--workspace", required=True); s.add_argument("kind", choices=CHANNEL_KINDS)
    s.add_argument("--to", action="append", default=[], help="email recipient (repeatable)")
    s.add_argument("--url-env", help="env var holding the Slack/webhook URL")
    s.add_argument("--secret-env", help="env var holding the webhook HMAC secret")
    s.add_argument("--min-level", choices=("info", "warning", "critical"), default="warning")
    s = sub.add_parser("alerts"); s.add_argument("--dry-run", action="store_true")
    s = sub.add_parser("dmarc-ingest"); g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--dir"); g.add_argument("--imap", action="store_true", help="use the [imap] config section")
    s = sub.add_parser("dmarc-summary"); s.add_argument("domain"); s.add_argument("--workspace", required=True); s.add_argument("--days", type=int, default=30)
    s = sub.add_parser("report"); s.add_argument("--workspace", required=True); s.add_argument("--out", required=True)
    s = sub.add_parser("run-once", help="DMARC intake, checks, alert delivery (for cron)")
    s.add_argument("--dry-run", action="store_true")
    s = sub.add_parser("schedule", help="loop forever (Docker entrypoint)"); s.add_argument("--dry-run", action="store_true")
    s = sub.add_parser("serve"); s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8000)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = config.load(args.config)
    store = Store(cfg.db)
    c = args.cmd
    if c == "init-db":
        print(f"Database ready: {cfg.db}")
    elif c == "workspace-add":
        wid = store.add_workspace(args.name, args.brand, args.max_domains)
        if args.color:
            store.x("UPDATE workspaces SET brand_color=? WHERE id=?", (args.color, wid))
        print(f"Workspace {args.name} created (id {wid}).")
    elif c == "user-add":
        uid = store.add_user(args.username, hash_password(_password(args)), args.admin)
        for w in args.workspace:
            store.add_member(uid, _ws(store, w)["id"])
        print(f"User {args.username} created.")
    elif c == "import":
        w = _ws(store, args.workspace)
        with open(args.file, encoding="utf-8-sig", errors="replace") as fh:
            parsed = parse_import(fh.read())
        res = store.add_domains(w["id"], parsed["domains"], parsed["selectors"])
        print(f"Added {len(res['added'])}, already present {len(res['existing'])}, over limit {len(res['over_limit'])}, "
              f"invalid {len(parsed['invalid'])}.")
        for line, val in parsed["invalid"][:20]:
            print(f"  line {line}: {val!r} is not a public domain name")
    elif c == "list":
        wid = _ws(store, args.workspace)["id"] if args.workspace else None
        for d in store.domains(wid):
            last = store.last_check(d["id"])
            print(f"{d['name']:40} {(last['grade'] or last['error']) if last else 'not checked'}")
    elif c == "check":
        wid = _ws(store, args.workspace)["id"] if args.workspace else None
        res = service.run_pass(store, live_probes(cfg.checks), cfg.checks, workspace_id=wid, domain=args.domain)
        if args.json:
            print(json.dumps(res, indent=2, default=str))
        else:
            for r in res:
                print(f"{r['domain']:40} {r['grade'] or r['error']:8} {len(r['changes'])} change(s), alert={r['level']}")
    elif c == "channel-add":
        w = _ws(store, args.workspace)
        conf = {"email": {"to": args.to}, "slack": {"url_env": args.url_env},
                "webhook": {"url_env": args.url_env, "secret_env": args.secret_env}}[args.kind]
        store.add_channel(w["id"], args.kind, conf, args.min_level)
        print(f"{args.kind} channel added to {w['name']}.")
    elif c == "alerts":
        for item, kind, status in alerts.deliver(store, alerts.Senders(cfg.smtp), dry_run=args.dry_run):
            print(f"outbox {item} -> {kind}: {status}")
    elif c == "dmarc-ingest":
        from .scheduler import default_workspace
        if args.imap and not cfg.imap:
            sys.exit("No [imap] section.")
        run = (lambda sink: from_directory(args.dir, sink)) if args.dir else (lambda sink: from_imap(cfg.imap, sink))
        print(json.dumps(ingest(store, run, default_workspace(store, cfg)), indent=2))
    elif c == "dmarc-summary":
        wid = _ws(store, args.workspace)["id"]
        print(json.dumps({"daily": store.dmarc_daily(wid, args.domain, args.days),
                          "sources": store.dmarc_sources(wid, args.domain, args.days, limit=20)}, indent=2))
    elif c == "report":
        html = render_html(store, _ws(store, args.workspace)["id"])
        if args.out.endswith(".pdf"):
            if not pdf_available():
                sys.exit("PDF needs WeasyPrint + Pango (pip install 'domainguard[pdf]'); write .html instead.")
            with open(args.out, "wb") as fh:
                fh.write(render_pdf(html))
        else:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(html)
        print(f"Report written to {args.out}")
    elif c == "run-once":
        from .scheduler import lock, run_once
        fh = lock(cfg.db)
        try:
            s = run_once(store, cfg, dry_run=args.dry_run)
        finally:
            fh.close()
        print(json.dumps({k: v for k, v in s.items() if k != "alerts"}, default=str))
    elif c == "schedule":
        from .scheduler import loop
        loop(cfg, dry_run=args.dry_run)
    elif c == "serve":
        import uvicorn
        from .web.app import create_app
        uvicorn.run(create_app(store), host=args.host, port=args.port, proxy_headers=False)


if __name__ == "__main__":
    main()
