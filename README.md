# domain-guard

A self-hostable monitor for domain and email-authentication health, built for agencies and MSPs that look after
dozens or hundreds of client domains. It follows the Healthchecks.io model: simple, reliable, self-serve, with a
BSD-3-Clause core you can run yourself. A hosted EU plan is designed in [HOSTED.md](HOSTED.md) but not built yet.

What it does:

- **Daily checks for every domain.** These cover SPF (the 10-lookup limit, void lookups, `+all`/`?all`), DMARC
  (policy, pct, rua, fallback to the organizational domain), DKIM on common and custom selectors, MTA-STS
  (policy, mode, MX coverage), TLS-RPT, BIMI, the TLS certificate (expiry, chain, hostname, weak protocols),
  HTTPS redirect and security headers, NS/MX/A/AAAA/CAA records, DNSSEC DS, and registration expiry via RDAP.
  Each domain gets a score (0-100), a grade and a prioritised "what to fix" list (48 finding types).
- **Change detection.** Each check is compared with the previous snapshot. Alerts fire on new problems, MX/NS
  changes, a weaker DMARC/SPF policy, a removed DS record, removed security headers and similar. Checks that
  failed because of the network carry the previous state forward. A network-caused finding must be seen on two
  runs in a row before it alerts, so a single DNS blip never pages anyone.
- **Alerts** by email (SMTP), Slack incoming webhook or a generic JSON webhook (HMAC-signed if you set a secret).
- **DMARC aggregate (RUA) report intake** from a directory or an IMAP mailbox. Reports can be XML, zip, gzip or
  `.eml`. You get per-domain daily summaries (volume, DMARC pass/fail, DKIM/SPF alignment, enforced messages)
  and a sending-source list. Reports are stored only for domains a workspace monitors, and each workspace sees
  only its own. Forensic (RUF) reports are always dropped.
- **Dashboard.** Server-rendered (FastAPI + Jinja2, no JavaScript). It has a domain list with grades, issues, a
  change timeline, DMARC charts in plain SVG, simple multi-client workspaces and a white-label weekly report.
- **Bulk import** from CSV or text. A **scheduler** loop or a cron entry. **Docker** and docker-compose.

## Quick start (local)

```sh
pip install .                       # Python 3.11+
export DOMAINGUARD_DB=./dg.sqlite3
domainguard workspace-add "Acme Ltd" --brand "Your Agency" --max-domains 150
domainguard user-add admin --admin  # prompts for a password (min 12 characters)
domainguard import clients.csv --workspace "Acme Ltd"   # CSV with a `domain` column, or one domain per line
domainguard check                   # runs the checks (network), stores results, detects changes
domainguard dmarc-ingest --dir ./reports
domainguard report --workspace "Acme Ltd" --out weekly.html
DOMAINGUARD_INSECURE_COOKIES=1 domainguard serve   # http://127.0.0.1:8000 (insecure cookies: local only)
```

Alert channels store the **names** of environment variables, never the secrets themselves:

```sh
domainguard channel-add --workspace "Acme Ltd" email --to ops@agency.eu
domainguard channel-add --workspace "Acme Ltd" slack --url-env SLACK_URL --min-level critical
domainguard channel-add --workspace "Acme Ltd" webhook --url-env WEBHOOK_URL --secret-env WEBHOOK_SECRET
domainguard alerts --dry-run        # shows what would be sent
```

## Self-hosting with Docker

1. Copy `domainguard.example.toml` to `domainguard.toml` and put secrets in a `.env` file. Neither file is
   committed.
2. Run `docker compose up -d --build`. This starts `web` (dashboard on 127.0.0.1:8000) and `scheduler`
   (`domainguard schedule`: checks every 24 h, DMARC intake every 60 min, alert delivery after each step).
3. Run `docker compose exec web domainguard user-add admin --admin`.
4. Put a TLS reverse proxy (Caddy, Traefik or nginx) in front of port 8000. Session cookies are `Secure`.

If you'd rather use cron than the loop, schedule `domainguard run-once` (with `--config`) once a day. A lock file
next to the database stops two runs from overlapping.

Point each client's DMARC record at your mailbox, for example
`v=DMARC1; p=none; rua=mailto:dmarc@reports.youragency.eu`. Then either set `[imap]` or drop the report files
into the `dmarc-inbox` folder. Reports are kept only for domains that a workspace monitors; a report for a domain
in two workspaces is stored once per workspace. For a single-tenant install you can instead send every report to
one workspace with `[dmarc] default_workspace = "Name"`.

IMAP handling: messages are fetched one at a time. Each one is stored first and only then flagged `\Seen` or moved
to `processed_folder` (UID MOVE, or COPY followed by a UID EXPUNGE of that message only, never a folder-wide
EXPUNGE). A message that cannot be processed is flagged `\Seen` or moved to `quarantine_folder`. A database
error leaves the message unseen so the next run retries it. When the rua address is on a different domain from the one being reported, the
receiving domain must publish an authorization record (RFC 7489 section 7.1):
`<client-domain>._report._dmarc.<your-domain> TXT "v=DMARC1"`.

## How it compares (honest)

| | domain-guard | EasyDMARC / PowerDMARC / dmarcian | MxToolbox | Oh Dear |
|---|---|---|---|---|
| Focus | domain + email-auth posture for many client domains | DMARC management (hosted SPF, reporting, MSP programs) | DNS/blacklist lookup tools + paid monitoring | website monitoring (uptime, SSL, broken links, DNS, domain expiry) |
| Self-hostable, open source | yes (BSD-3) | no | no | no |
| DMARC report intake | yes, basic (daily summary, sources) | yes, much deeper (threat intel, source identification, forensic, hosted SPF/flattening) | yes (paid) | no |
| Uptime / page monitoring | no | no | partly | yes, its core |
| Blacklist (RBL) monitoring | no (phase 2 at the earliest) | some | yes, its strength | no |
| Price | free self-hosted; hosted plan planned per domain | EasyDMARC free tier up to 10k emails, paid from ~$35/mo (research note, verify) | free lookups, paid plans | no free tier |

When to pick something else:

- You need managed DMARC enforcement: hosted SPF flattening, sender identification by name, forensic analysis,
  someone to call. EasyDMARC, PowerDMARC and dmarcian are far more complete.
- You need uptime monitoring. Use Oh Dear, Healthchecks or Uptime Kuma; domain-guard does not watch pages.
- You need blacklist checks. Use MxToolbox.

domain-guard is for the case where you look after 25-500 domains, want one weekly view of posture plus alerts
when something changes, and prefer self-hosting or EU-only hosting.

## Dependency decisions

- **DMARC parser: our own small parser (`domainguard/dmarc/parser.py`, ~200 lines), not parsedmarc.**
  parsedmarc (Apache-2.0, mature, widely used) is a good tool, but in version 11.0.3 (PyPI, checked 2026-10-14)
  it declares 44 requirement lines. They include elasticsearch, opensearch-py, kafka-python, boto3,
  azure-identity, msgraph/gmail clients, maxminddb and lxml. That is far too heavy for a small self-hosted core.
  It also carries GeoIP and reverse-DNS enrichment that we would have to turn off. Aggregate XML is a small
  format, so our parser uses `defusedxml` with DTDs, entities and external references forbidden. It stream-caps
  decompression and computes DKIM/SPF alignment itself from `<auth_results>`, rather than trusting only the
  reporter's `<policy_evaluated>`. It accepts RFC 7489 and the DMARCbis namespace. If deep enrichment is ever
  wanted, parsedmarc could run as an optional sidecar that exports JSON.
- **defusedxml 0.7.1** (PSF): safe XML. It is the only parsing dependency.
- **Public Suffix List** (MPL-2.0, bundled as `domainguard/data/public_suffix_list.dat`, version 2026-10-07):
  used to find the organizational domain for relaxed DMARC alignment. Refresh it with `tools/update_psl.sh`.
- **Docker image:** installs from `requirements.lock`, which pins every version and lists PyPI sha256 hashes
  (`pip install --require-hashes`). It was checked with `pip download` for linux/cp313.
- **FastAPI + Jinja2 + python-multipart + uvicorn**: a small, server-rendered web app with no frontend build.
- **No other runtime dependencies.** Passwords use stdlib `hashlib.scrypt`. Sessions are stored server-side in
  SQLite. DNS goes through the engine's own wire-format resolver (no dnspython). IMAP and SMTP use the stdlib.
- **PDF: optional (`pip install 'domainguard[pdf]'`, WeasyPrint, BSD-3).** WeasyPrint needs the Pango/GObject
  system libraries. On the build machine it was installed but failed to load (`libgobject-2.0-0` not found),
  so it is not a "light" library. The weekly report is therefore HTML with print CSS by default: open it and
  "Save as PDF". The dashboard and CLI produce a PDF only when WeasyPrint actually loads. A PDF-enabled image
  needs `apt-get install libpango-1.0-0 libpangoft2-1.0-0` (not in the default Dockerfile).

## Check engine origin

`domainguard/engine/` is a copy of the reviewed engine from
`products/apify-utility-actors/actors/domain-health-monitor` (v0.2.0, after independent review 2: 16 findings
fixed, 35 mutants killed). Only the imports were changed. See [domainguard/engine/ORIGIN.md](domainguard/engine/ORIGIN.md). The
actor's engine tests were ported to `tests/engine/`; the Apify-only tests (charging, actor I/O, key-value store
locks) were dropped.

## Security

- **Dashboard accounts.** Local accounts only. Passwords are hashed with scrypt (N=2^14, r=8, p=1, 16-byte salt)
  and must be at least 12 characters. Unknown users still cost one scrypt round, so usernames can't be probed by
  timing. Accounts are created from the CLI only (no sign-up page).
- **Sessions.** A random token in an HttpOnly, Secure, SameSite=Lax cookie. Only its SHA-256 is stored.
  Sessions expire after 14 days and logout deletes them.
- **CSRF.** Every POST carries a per-session token. The login form uses a double-submit cookie (SameSite=Strict).
- **Rate limits.** Only failed logins count: 5 per 5 minutes per (IP, user name) and 30 per 5 minutes per IP.
  Any POST: 60/min per user. The limits are kept in memory, so they apply per process, and the store is capped
  at 10,000 keys. Behind a reverse proxy every client shares the proxy's IP.
- **Headers and access.** CSP `default-src 'none'` (no scripts at all), `X-Frame-Options: DENY`, `no-store`.
  Workspace access is checked on every route, and another workspace's resources return 404.
- **IMAP.** IMAPS only, with `ssl.create_default_context()` (certificate and host name verified). Each message
  is handled on its own, so a malformed (poison) message cannot stop the run. The MIME walk is capped at depth 8
  and 200 parts.
- **XML.** DTDs, entities and external references are refused. The caps are: 10 MB input, 50 MB decompressed
  (streamed; zip headers are not trusted), 200x expansion ratio, 5 zip members, 100,000 records per report,
  15 MB per email.
- **SSRF.** HTTP checks only reach the monitored domains themselves (engine `netkit`: every hop is resolved and
  the connection pinned to the checked IP; private, link-local, NAT64 and 6to4 ranges are blocked). Webhook
  alerts use the same guard, https only, with no redirects. Slack URLs must be on `hooks.slack.com`.
- **Secrets.** The config file refuses keys like `password = ...`; secrets come from environment variables
  named in `*_env` keys. Error texts stored in the outbox are redacted.

## GDPR notes (not legal advice)

- **Aggregate (RUA) reports** contain the sending server's IP address, message counts, the domains involved and
  authentication results. They contain no mailbox addresses, subjects or content. Sending IPs mostly belong to
  mail providers and companies, but an IP can sometimes identify a person (for example a home server), so treat
  the data as possibly personal. Purpose: email security (legitimate interest, Art. 6(1)(f)). Data
  minimisation: we store per-row IP, count, disposition, header-from domain and alignment flags, not the raw XML.
- **Forensic (RUF) reports** can contain headers, subjects and recipient addresses, which are personal data.
  They are always dropped (this is a product decision, not a setting). A message is treated as forensic if a
  `message/feedback-report` or `text/rfc822-headers` part appears anywhere in its MIME tree, including inside
  forwarded `message/rfc822` parts. Nothing from it is stored, only a counter. Aggregate reports forwarded as
  `message/rfc822` are unwrapped and processed. Recommendation: don't publish `ruf=` at all. If mail
  arrives anyway, the IMAP reader marks it seen. Delete it from the mailbox under your own retention policy.
- **Retention.** Check history keeps 400 snapshots per domain; full results are kept only for the latest 5.
  DMARC rows are kept until you delete them (an automatic retention setting is planned for phase 2).
- **Location.** When self-hosted, the data stays where you run it. Checks contact the monitored domains, the
  IANA RDAP bootstrap and the registry's RDAP server. With `dnsResolver = cloudflare|google`, or the automatic
  DoH fallback when port 53 is blocked, DNS queries go to that provider.

## Known limitations

- DMARC alignment uses the bundled Public Suffix List. The check engine's DMARC inheritance and CAA lookups
  still use its own short suffix list (copied code, left unchanged).
- No volume cap on DMARC messages in self-hosting. The 10k-messages/month free-tier cap applies to the hosted
  plan only. Fixed safety caps: 200,000 rows per message, 1,000,000 rows per run (the rest waits for the next run).
- A report is counted on the UTC day its `begin` timestamp falls on.
- A failed alert delivery retries the whole entry, up to 5 attempts. A channel that already succeeded can get a
  duplicate.
- SQLite with a single scheduler process. That is fine for thousands of domains, not for a multi-tenant SaaS.

## Development

```sh
nice -n 10 python3 -m pytest -q tests      # offline: DNS/HTTP/TLS/IMAP/SMTP are faked
nice -n 10 python3 tools/mutate.py         # mutation check: DMARC alignment, summaries, change detection
```
