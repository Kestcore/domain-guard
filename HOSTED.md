# Hosted plan design (not built: no billing, no sign-up, no infrastructure)

Like Healthchecks.io, the open-source core is the product and the hosted service sells convenience: no server
to run, a ready rua mailbox, white-label reports and EU-only hosting. Everything below is a plan to validate.
The prices are estimates from `ideas/healthchecks-like.md`.

## Plans

| Plan | Price | Domains | DMARC intake | Workspaces | Extras |
|---|---|---|---|---|---|
| Free | €0 | 3 | up to 10k messages/month (hosted only; self-hosting has no volume cap) | 1 | email alerts, daily checks |
| Freelancer | €19/mo | 25 | up to 250k msg/mo | 5 | Slack/webhook, weekly report |
| Agency | €59/mo | 150 | up to 2M msg/mo | 50 | white-label reports (logo, colour, sender domain), 2 years of history |
| MSP | €149/mo | 500 | up to 10M msg/mo | unlimited | API, sub-accounts, SSO later, priority support by email |

- Annual billing: two months free. EUR prices, VAT handled by the payment provider (merchant of record keeps the
  solo founder out of EU VAT OSS work). Over-limit: warn, never silently stop checking. Read-only after 14 days.
- Hard limits already exist in the core: `workspaces.max_domains` (enforced on import and in the dashboard).
- The free tier exists for discovery (SEO checker pages lead to "monitor this domain for free"), as on Healthchecks.

## Hosted architecture (phase 2+)

- One EU provider (Hetzner DE/FI or Scaleway FR), no US subprocessors in the data path.
- Inbound mail: own MX (Postfix or Haraka) on `reports.<brand>.eu`, one rua address per workspace
  (`<token>@reports...`), the external-destination authorization record published per client domain
  automatically (`<client>._report._dmarc.reports.<brand>.eu TXT "v=DMARC1"`), forensic reports rejected at SMTP.
- Postgres instead of SQLite (multi-tenant row-level workspace scoping), a worker queue for checks
  (one domain at a time per worker, per-registry RDAP rate limits), object storage not needed (no raw reports kept).
- Outbound alert email through an EU transactional provider or own Postfix with DKIM/SPF/DMARC p=reject.
- Backups: encrypted nightly dumps to a second EU location; restore tested monthly.

## Subprocessors (target list, all EU)

Hosting (Hetzner Online GmbH, DE), payment/merchant of record (to choose; prefer EU, e.g. Paddle is UK, Lemon
Squeezy US: decide consciously and list it), transactional email (EU provider), error monitoring (self-hosted
GlitchTip or none). Publish the list with 30 days' notice of changes.

## DPA template outline (for customers; have it reviewed by a lawyer before use)

1. Parties, roles (customer = controller, provider = processor), subject matter and duration.
2. Nature and purpose: monitoring the customer's domains and processing DMARC aggregate reports for email security.
3. Data categories: sending IP addresses, domain names, message counts, authentication results; account data of
   the customer's users (name, email, password hash). No forensic reports (rejected by design).
4. Data subjects: operators of sending mail servers (where IPs identify a person), customer staff.
5. Processor obligations (Art. 28(3) GDPR): documented instructions only, confidentiality, security (Art. 32),
   subprocessors with prior general authorisation and objection right, assistance with data-subject requests and
   DPIAs, deletion/return at the end, audits/information.
6. Technical and organisational measures annex: EU-only hosting, encryption in transit (TLS) and at rest (disk),
   scrypt password hashing, least-privilege access, logging without report content, backups, incident response
   (notify without undue delay, target 48 h).
7. International transfers: none planned (EU/EEA only); if ever needed, SCCs and a transfer impact assessment.
8. Retention: DMARC rows 13 months by default (configurable per plan), check history per plan, deletion 30 days
   after account closure, backups age out in 30 days.
9. Liability and governing law (founder's jurisdiction).

## What the founder must do (never done by the agent)

- Choose the company form and payment provider, create accounts, sign the hosting DPA.
- Register domains (`<brand>.eu`, `reports.<brand>.eu`), set up MX and outbound mail.
- Have the DPA, privacy policy and terms reviewed by a lawyer.
- Decide the licence of the engine copy (it originates in the founder's Apify actor; confirm BSD-3 relicensing).
