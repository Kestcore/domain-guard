"""Finding catalogue, score and prioritized fix list. Every finding the checks can emit is defined here once, with a
plain-language explanation and a fix, so the dataset, the fix list and the monitor's 'new problems' agree."""
from __future__ import annotations

SEVERITY_POINTS = {"critical": 30, "high": 12, "medium": 5, "low": 2, "info": 0}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")

# code: (severity, category, title, why it matters, how to fix)
CATALOGUE = {
    # ---- DNS
    "dns_no_address": ("high", "dns", "The domain has no A or AAAA record",
                       "Browsers cannot reach the bare domain, so visitors typing it get an error.",
                       "Add an A (and ideally AAAA) record, or a redirect service, for the apex domain."),
    "dns_single_ns": ("medium", "dns", "Only one name server",
                      "If that one server is down, the whole domain (web and email) disappears.",
                      "Use at least two name servers, preferably on different networks (most DNS hosts give you 2-4)."),
    "dns_no_caa": ("low", "dns", "No CAA record",
                   "Any certificate authority may issue certificates for your domain.",
                   "Add CAA records naming the CA(s) you use, e.g. `0 issue \"letsencrypt.org\"`."),
    "dnssec_missing": ("low", "dns", "DNSSEC is not enabled",
                       "DNS answers for your domain can be forged on the way to a resolver (cache poisoning).",
                       "Turn on DNSSEC at your DNS host, then publish the DS record at your registrar."),
    "dnssec_not_validated": ("info", "dns", "DS record published but answers are not validated",
                             "A DS record exists at the parent but the resolver did not validate your zone: the "
                             "signatures may be broken, which makes validating resolvers fail to resolve you.",
                             "Check your zone with a DNSSEC debugger and re-sign or update the DS record."),
    # ---- TLS
    "tls_unreachable": ("high", "tls", "No HTTPS answer on port 443",
                        "Visitors and browsers that try HTTPS get a connection error.",
                        "Serve HTTPS on port 443 with a valid certificate (Let's Encrypt is free)."),
    "tls_invalid_chain": ("critical", "tls", "Certificate is not trusted",
                          "Browsers show a full-page security warning; most visitors leave.",
                          "Install a certificate from a public CA and serve the full intermediate chain."),
    "tls_hostname_mismatch": ("critical", "tls", "Certificate does not cover this domain name",
                              "Browsers show a security warning because the certificate is for another name.",
                              "Issue a certificate that lists this name (and www) in its Subject Alternative Names."),
    "tls_expired": ("critical", "tls", "Certificate has expired",
                    "Browsers block the site with a security warning.",
                    "Renew the certificate now and check that automatic renewal works."),
    "tls_expires_soon": ("high", "tls", "Certificate expires soon",
                         "When it expires, browsers block the site.",
                         "Renew it, and make sure automatic renewal (e.g. certbot timer) is running."),
    "tls_legacy_protocol": ("medium", "tls", "Server accepts TLS 1.0 or 1.1",
                            "These protocol versions are deprecated (RFC 8996) and fail compliance scans (PCI DSS).",
                            "Disable TLS 1.0 and 1.1 in the web server or CDN; keep TLS 1.2 and 1.3."),
    "tls_weak_cipher": ("medium", "tls", "Weak cipher negotiated",
                        "The connection used a cipher without forward secrecy or authenticated encryption.",
                        "Prefer ECDHE with AES-GCM or ChaCha20 (e.g. Mozilla's 'intermediate' configuration)."),
    # ---- HTTP
    "http_unreachable": ("high", "http", "Website does not answer",
                         "Neither http:// nor https:// returned a page.",
                         "Check the web server, DNS A/AAAA records and firewall."),
    "no_https_redirect": ("high", "http", "http:// does not redirect to https://",
                          "Visitors who type the bare domain stay on an unencrypted connection.",
                          "Add a permanent (301/308) redirect from http:// to https:// for every path."),
    "hsts_missing": ("medium", "http", "No Strict-Transport-Security header",
                     "Browsers may still try plain http:// first, which an attacker on the network can intercept.",
                     "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` over HTTPS."),
    "hsts_short": ("low", "http", "HSTS max-age is shorter than 6 months",
                   "A short max-age gives little protection between visits.",
                   "Raise max-age to at least 15768000 (6 months), ideally 31536000 (1 year)."),
    "csp_missing": ("low", "http", "No Content-Security-Policy header",
                    "Without a CSP, an injected script (XSS) can run with full access to the page.",
                    "Start with `Content-Security-Policy-Report-Only` to learn what loads, then enforce it."),
    "xcto_missing": ("low", "http", "No X-Content-Type-Options header",
                     "Browsers may guess file types and run an uploaded file as script.",
                     "Send `X-Content-Type-Options: nosniff`."),
    "frame_options_missing": ("low", "http", "Page can be framed by other sites",
                              "Other sites can embed your pages invisibly to trick clicks (clickjacking).",
                              "Send `X-Frame-Options: DENY` (or SAMEORIGIN) or CSP `frame-ancestors 'self'`."),
    "referrer_policy_missing": ("low", "http", "No Referrer-Policy header",
                                "Full URLs (which can contain private paths or tokens) may leak to other sites.",
                                "Send `Referrer-Policy: strict-origin-when-cross-origin`."),
    # ---- Email
    "spf_missing": ("high", "email", "No SPF record",
                    "Anyone can send email that claims to come from your domain; receivers trust it less.",
                    "Publish one TXT record like `v=spf1 include:<your mail provider> -all`. If the domain sends no "
                    "mail, publish `v=spf1 -all`."),
    "spf_multiple": ("high", "email", "More than one SPF record",
                     "Two `v=spf1` records make SPF fail with a permanent error for every message.",
                     "Merge them into a single TXT record."),
    "spf_syntax": ("high", "email", "SPF record has a syntax error",
                   "Receivers treat an invalid SPF record as a permanent error.",
                   "Fix the listed term; each term is a mechanism like ip4:, include:, a, mx or all."),
    "spf_too_many_lookups": ("high", "email", "SPF needs more than 10 DNS lookups",
                             "RFC 7208 limits SPF to 10 lookups; above that, SPF fails and mail may be rejected.",
                             "Remove unused include: entries or replace some with ip4:/ip6: ranges."),
    "spf_include_permerror": ("high", "email", "An SPF include or redirect points to a domain without exactly one SPF record",
                              "Receivers stop evaluating with a permanent error: SPF fails for all your mail.",
                              "Fix or remove the listed include:/redirect= target (typos and retired providers are common)."),
    "spf_void_lookups": ("medium", "email", "SPF causes more than 2 empty DNS lookups",
                         "RFC 7208 lets receivers fail SPF after 2 lookups that return nothing.",
                         "Remove include: entries whose domains no longer publish records."),
    "spf_ptr": ("low", "email", "SPF uses the ptr mechanism",
                "ptr is slow, unreliable and discouraged by RFC 7208; some receivers ignore it.",
                "Replace ptr with ip4:/ip6: ranges or include: of your provider."),
    "spf_pass_all": ("critical", "email", "SPF allows the whole internet (+all)",
                     "`+all` tells receivers every server may send as you: SPF protects nothing.",
                     "End the record with `-all` (or `~all` while testing)."),
    "spf_neutral_all": ("medium", "email", "SPF ends with ?all or has no all",
                        "Receivers get no instruction about mail from unlisted servers.",
                        "End the record with `-all` (or `~all`)."),
    "dmarc_missing": ("high", "email", "No DMARC record",
                      "Spoofed mail using your domain is not blocked, and Gmail/Yahoo require DMARC for bulk senders.",
                      "Publish `_dmarc` TXT `v=DMARC1; p=none; rua=mailto:<you>` to start, then move to quarantine/reject."),
    "dmarc_invalid": ("high", "email", "DMARC record is invalid",
                      "Receivers ignore an invalid DMARC record.",
                      "It must start with `v=DMARC1;` and have a `p=` tag (none, quarantine or reject)."),
    "dmarc_policy_none": ("medium", "email", "DMARC policy is p=none",
                          "Spoofed mail is only reported, not blocked.",
                          "After checking the reports, move to `p=quarantine`, then `p=reject`."),
    "dmarc_pct_partial": ("low", "email", "DMARC applies to only part of the mail (pct < 100)",
                          "Some spoofed mail escapes the policy.",
                          "Raise `pct` to 100 (or remove it) once you are confident."),
    "dmarc_no_rua": ("low", "email", "DMARC has no aggregate report address (rua)",
                     "You get no reports showing who sends mail as your domain.",
                     "Add `rua=mailto:dmarc@<your domain>` (or a DMARC report service address)."),
    "dkim_not_found": ("low", "email", "No DKIM key found on common selectors",
                       "Without DKIM, DMARC relies on SPF alone and forwarded mail often fails.",
                       "DKIM selectors cannot be listed from DNS, so a key under an unusual name is not seen. If you "
                       "sign mail, add your selector to the input; otherwise enable DKIM at your mail provider."),
    "mta_sts_missing": ("low", "email", "No MTA-STS policy",
                        "Mail sent to you can be downgraded to unencrypted SMTP by an attacker.",
                        "Publish `_mta-sts` TXT and a policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt."),
    "mta_sts_broken": ("medium", "email", "MTA-STS record exists but the policy file is broken",
                       "Senders cannot apply the policy; in enforce mode, mail can bounce.",
                       "Serve a valid policy (version: STSv1, mode, mx, max_age) over HTTPS with a valid certificate."),
    "mta_sts_mx_mismatch": ("high", "email", "MTA-STS policy does not list all your MX hosts",
                            "Senders that enforce the policy refuse to deliver to MX hosts it does not list.",
                            "Add every MX host (or a matching *.domain pattern) as an `mx:` line in the policy file."),
    "mta_sts_mode_none": ("info", "email", "MTA-STS policy is in mode none",
                          "The policy is published but tells senders to ignore it.",
                          "Use `mode: testing` with TLS-RPT, then `mode: enforce`."),
    "tlsrpt_invalid": ("low", "email", "TLS-RPT record has no valid rua=",
                       "Without a mailto: or https: report address no reports can be sent.",
                       "Publish `_smtp._tls` TXT `v=TLSRPTv1; rua=mailto:<you>`."),
    "tlsrpt_missing": ("info", "email", "No TLS-RPT record",
                       "You will not hear about failed encrypted deliveries to your mail servers.",
                       "Publish `_smtp._tls` TXT `v=TLSRPTv1; rua=mailto:<you>`."),
    "bimi_missing": ("info", "email", "No BIMI record",
                     "Optional: BIMI shows your logo in some inboxes (needs DMARC enforcement).",
                     "Publish `default._bimi` TXT with your SVG logo URL once DMARC is at quarantine or reject."),
    "mx_missing": ("info", "email", "No MX record",
                   "The domain cannot receive email. That is fine if intended.",
                   "If the domain should not get mail, publish a null MX (`0 .`, RFC 7505)."),
    # ---- Registration
    "domain_expires_soon": ("critical", "registration", "Domain registration expires soon",
                            "If it lapses, the website and email stop and someone else can register the name.",
                            "Renew at your registrar and turn on auto-renew."),
    "domain_expiry_unknown": ("info", "registration", "Registration expiry could not be read",
                              "The registry's RDAP service did not give an expiry date.",
                              "Check the expiry date in your registrar's dashboard."),
}


def finding(code: str, detail: str | None = None, network: bool = False) -> dict:
    """network=True: the finding comes from a failed connection, not from a record or header the domain publishes.
    Monitor mode waits for two runs in a row before alerting on such findings (high/critical)."""
    sev, cat, title, why, fix = CATALOGUE[code]
    out = {"code": code, "severity": sev, "category": cat, "title": title, "why": why, "fix": fix}
    if detail:
        out["detail"] = detail
    if network:
        out["network"] = True
    return out


def score(findings: list) -> int:
    """100 minus points per finding (critical 30, high 12, medium 5, low 2, info 0), at least 0."""
    lost = sum(SEVERITY_POINTS[f["severity"]] for f in findings)
    return max(0, 100 - lost)


def grade(points: int) -> str:
    for limit, g in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if points >= limit:
            return g
    return "F"


def fix_list(findings: list) -> list:
    """Most severe first; within a severity, registration/TLS (site-breaking) before email before headers."""
    cat_rank = {"registration": 0, "tls": 1, "dns": 2, "email": 3, "http": 4}
    ordered = sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f["severity"]), cat_rank[f["category"]], f["code"]))
    return [dict(f, priority=i + 1) for i, f in enumerate(ordered) if f["severity"] != "info"]
