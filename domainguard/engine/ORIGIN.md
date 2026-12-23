# Origin of this engine

Copied on 2026-10-14 from `products/apify-utility-actors/actors/domain-health-monitor/` (actor version 0.2.0),
after the independent "review 2" recorded in `products/apify-utility-actors/REVIEW.md`
(section "domain-health-monitor: review 2 (2026-10-14)": 16 findings, all fixed; 35 mutants, all killed).

| here | source | change |
|---|---|---|
| dnswire.py | src/dnswire.py (sha1 4844840e) | none |
| checks.py | src/checks.py (sha1 91a73fe3) | `utilkit.` imports -> `.netkit.` |
| scoring.py | src/scoring.py (sha1 c85a4568) | none |
| monitor.py | src/monitor.py (sha1 347a24af) | none (`store_key` is unused here) |
| netkit/{http,errors,limits,robots}.py | utilkit/ of the same actor | none (SSRF guard: per-hop resolve, IP pinning, NAT64/6to4 blocks) |
| ../runner.py `check_domain`, `norm_domain`, `Probes` | src/run.py | Apify I/O, charging and key-value store removed |
| tests/engine/* | tests/ of the actor | imports rewritten; Apify-only tests (charging, run_with_actor, input schema) dropped |

When the actor gets a fix, port it here (and vice versa). Both are by the same author; the actor code is not
published under another licence, so relicensing the copy as BSD-3-Clause is the owner's call (founder step: confirm).
