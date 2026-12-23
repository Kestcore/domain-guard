"""Organizational domain (RFC 7489 section 3.2) from the bundled Public Suffix List
(data/public_suffix_list.dat, MPL-2.0, version line inside the file; ICANN and private sections both used,
as DMARC implementations commonly do). Refresh: tools/update_psl.sh (founder/maintainer step)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

PSL_PATH = Path(__file__).parent / "data" / "public_suffix_list.dat"


@lru_cache(maxsize=1)
def rules() -> tuple:
    normal, wild, exc = set(), set(), set()
    for line in PSL_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        r = line.split()[0].lower()
        try:
            r = ".".join(lab.encode("idna").decode("ascii") if not lab.isascii() and lab != "*" else lab
                         for lab in r.lstrip("!").split(".")) if not r.startswith("!") else \
                "!" + ".".join(lab.encode("idna").decode("ascii") if not lab.isascii() else lab
                               for lab in r[1:].split("."))
        except UnicodeError:
            continue
        if r.startswith("!"):
            exc.add(r[1:])
        elif r.startswith("*."):
            wild.add(r[2:])
        else:
            normal.add(r)
    return frozenset(normal), frozenset(wild), frozenset(exc)


def public_suffix_len(labels: list) -> int:
    """Number of labels in the public suffix of `labels` (default rule '*' = 1)."""
    normal, wild, exc = rules()
    best = 1
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        n = len(labels) - i
        if cand in exc:
            return n - 1               # exception rules win and drop their leftmost label
        if cand in normal and n > best:
            best = n
        if i + 1 < len(labels) and ".".join(labels[i + 1:]) in wild and n > best:
            best = n
    return best


def org_domain(domain: str) -> str:
    labels = [x for x in domain.lower().rstrip(".").split(".") if x]
    if not labels:
        return ""
    n = public_suffix_len(labels)
    return ".".join(labels[-(n + 1):]) if len(labels) > n else ".".join(labels)
