# Origin of this engine

Copied on 2026-10-14 from the author's domain-health-monitor tool (version 0.2.0), after its second review
round (16 findings, all fixed; 35 mutants, all killed).

| here | source | change |
|---|---|---|
| dnswire.py | src/dnswire.py (sha1 4844840e) | none |
| checks.py | src/checks.py (sha1 91a73fe3) | `utilkit.` imports -> `.netkit.` |
| scoring.py | src/scoring.py (sha1 c85a4568) | none |
| monitor.py | src/monitor.py (sha1 347a24af) | none (`store_key` is unused here) |
| netkit/{http,errors,limits,robots}.py | utilkit/ of the same actor | none (SSRF guard: per-hop resolve, IP pinning, NAT64/6to4 blocks) |
| ../runner.py `check_domain`, `norm_domain`, `Probes` | src/run.py | Apify I/O, charging and key-value store removed |
| tests/engine/* | tests/ of the actor | imports rewritten; Apify-only tests (charging, run_with_actor, input schema) dropped |

When the actor gets a fix, port it here (and vice versa). Both are by the same author; this copy is licensed
BSD-3-Clause like the rest of the repository.
