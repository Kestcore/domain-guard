# domain-guard: independent security review (2026-10-14), findings and fix log

Every fix has a test in `tests/test_security_review.py` that fails without the fix. The mutation run
(`tools/mutate.py`) removes or weakens each fix in turn; all of these mutants are killed. Decisions from the
coordinator: forensic reports are always dropped (not configurable); the 10k-message cap applies only to the
hosted plan.

## Findings

| # | Severity | Finding |
|---|---|---|
| 1 | HIGH | Poison-message DoS. One exception in a message (parser bug, RecursionError, MemoryError) ended the whole intake run. The MIME tree was materialised with `list(walk())` (no depth bound). The message was never marked, so it was retried forever. Reports were stored after the run rather than per message, and mail was flagged before being stored. |
| 2 | HIGH | IMAPS without an explicit verified SSL context. |
| 3 | MEDIUM | DMARC reports had no workspace. Every workspace's dashboard and report showed any workspace's data for a domain name. |
| 4 | MEDIUM | Reports for domains no one monitors were stored (anyone could fill the database by mailing the rua address). The dedup key (org, report_id) ignored the domain. No row caps per message or per run. |
| 5 | MEDIUM | IMAP move: `\Deleted` was set even when COPY failed, and a folder-wide EXPUNGE removed other clients' deleted mail. |
| L1 | LOW | Every login attempt counted toward the limit (an attacker could lock out a user), and the key was IP-only or user-only. |
| L2 | LOW | `save_report` was not one transaction (a crash left a report header without rows). |
| L3 | LOW | Free-text `?msg=` was reflected on the page (content injection or phishing text in a trusted UI). |
| L4 | LOW | The rate-limiter dict was unbounded when all keys were fresh. |
| L5 | LOW | Relaxed alignment used a short suffix list instead of the Public Suffix List. |
| L6 | LOW | docker-compose config mount was undocumented (a missing file becomes a directory); dependencies were unpinned. |
| L7 | LOW | Forensic detection looked only at the first 50 parts. |
| L8 | LOW | Aggregate reports wrapped in `message/rfc822` (forwarded) were classified as forensic and lost. |

## Fix log

- **1 (poison messages)**, in `dmarc/intake.py`:
  - `reports_of()` wraps each message or file in `except Exception`; the error is counted as `poison` and no content is echoed.
  - `iter_parts()` is an iterative walk capped at depth 8 (`MAX_DEPTH`) and 200 parts (`MAX_PARTS`); anything bigger is `too_complex`.
  - Poison messages are flagged `\Seen` or moved to `quarantine_folder`.
  - Reports go to `sink(reports)` once per message, and `_done()` (flag or move) runs only after the sink returns. A storage error propagates and leaves the message unseen.
  - Tests: `F1PoisonMessages` (7 tests). Mutants: `except ReportError`, each half of the depth/part cap, flag before store, poison not marked.
- **2 (IMAP TLS):** `imap_connect()` uses `IMAP4_SSL(..., ssl_context=ssl.create_default_context())`. STARTTLS is not used. Test `F2ImapTls` asserts `verify_mode == CERT_REQUIRED` and `check_hostname`. Mutant: unverified context.
- **3 (workspace scoping):**
  - `dmarc_reports` and `dmarc_rows` carry `workspace_id`.
  - `dmarc_daily` and `dmarc_sources` take the workspace, and the web page, report and CLI pass it.
  - `StoreSink` maps a report to every workspace that monitors its domain (one copy each).
  - Single-tenant self-hosting can use `[dmarc] default_workspace` instead.
  - Tests: `F3WorkspaceScoping` (4 tests, including a logged-in user of another workspace). Mutants: workspace filter removed from both queries.
- **4 (unmonitored, dedup, caps):**
  - Unmonitored domains are dropped and counted as `unmonitored`.
  - The dedup key is `UNIQUE(workspace_id, org_name, report_id, domain)`.
  - Caps: `MAX_ROWS_PER_MESSAGE` = 200,000 (the message's reports are dropped, `message_row_cap`) and `MAX_ROWS_PER_RUN` = 1,000,000 (`StopRun`: the current message stays unseen for the next run).
  - Tests: `F4UnmonitoredDedupCaps` (4 tests). Mutants: fallback workspace, domain dropped from the key, message cap weakened, run cap ignored.
- **5 (IMAP move):**
  - Uses UID MOVE when the server advertises MOVE.
  - Otherwise: COPY, and only on `OK` set `\Deleted` plus `UID EXPUNGE <uid>` (only with UIDPLUS). Without UIDPLUS the message stays flagged `\Deleted` and we never expunge.
  - If COPY fails, the message is flagged `\Seen` and nothing is deleted. There is no folder-wide EXPUNGE (the fake server fails the test if one is called).
  - Tests: `F5ImapMove` (4 tests). Mutants: COPY result ignored, UIDPLUS ignored, MOVE ignored.
- **L1:** `RateLimiter.blocked()` / `hit()` are used, and only failed logins hit. Keys: 5 per 5 minutes per `IP|user` and 30 per 5 minutes per IP. Test: successful logins never throttle, and bob's failures do not lock out alice. Mutants: counting successes, IP-only key.
- **L2:** `save_report` runs in `BEGIN IMMEDIATE` … `COMMIT`, with `ROLLBACK` on any error. Test: a NOT NULL violation in the middle of the rows leaves no report and no rows. Mutant: no BEGIN.
- **L3:** the bulk-add result travels as integer query parameters (`added`, `existing`, `invalid`, `over`, at most 6 digits each), and the template builds the sentence. Test: `?msg=` is never shown. Mutant: the old reflection restored in the template.
- **L4:** the limiter prunes expired keys first, then keeps the newest half once it exceeds `MAX_KEYS` (10,000). Test: 25,000 fresh keys. Mutant: the hard cap removed.
- **L5:**
  - Bundled `domainguard/data/public_suffix_list.dat` (MPL-2.0, VERSION 2026-10-07_07-28-19_UTC, sha256 ba7d836c…2612), parsed by `psl.py` (normal, wildcard and exception rules; ICANN and private sections).
  - `tools/update_psl.sh` refreshes it. The engine's own suffix list (DMARC inheritance, CAA) is unchanged.
  - Test: co.uk, com.au, `*.ck` / `!www.ck`, github.io, gov.pl. Mutant: back to the engine list.
- **L6:**
  - `requirements.lock` has 17 runtime packages plus setuptools as the build backend, each pinned with every PyPI sha256 for that version. It was verified with `pip download --require-hashes` for manylinux/cp313.
  - The Dockerfile uses `pip install --require-hashes -r requirements.lock`, then `--no-deps --no-build-isolation .`.
  - docker-compose explains the config, inbox and `.env` setup, including the empty-directory trap.
  - Test: the lock and Dockerfile contents. Not mutated (static files).
- **L7:** forensic detection runs over every part from `iter_parts()` (the whole tree within the caps), including nested `message/rfc822`. Test: a feedback part after 60 filler parts, and a forwarded forensic message. Mutant: `parts[:50]`.
- **L8:** `message/rfc822` is no longer a forensic marker. The walk descends into it, so a forwarded aggregate report is unwrapped, while a forwarded forensic report is still dropped. Test: forwarded aggregate gives `aggregate`. Mutant: no descent into `message/*`.

## Results after the fixes (nice -n 10)

```
nice -n 10 python3 -m pytest -q -p no:cacheprovider tests
161 passed, 4 warnings in 2.52s
nice -n 10 python3 tools/mutate.py
mutants: 65, killed: 65, survived: 0 []
```
(The 4 warnings are DeprecationWarnings for the engine's deliberate TLS 1.0/1.1 probe.)
