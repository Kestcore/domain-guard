"""robots.txt parsing and matching per RFC 9309 (https://www.rfc-editor.org/rfc/rfc9309).

- Groups for our product token win over the `*` group; several groups for the same agent are merged.
- The longest matching rule wins; on equal length `allow` wins. `*` wildcards and the `$` end anchor are supported.
- A 4xx robots.txt means "no rules" (crawl allowed); a 5xx or an unreachable server means "disallow everything".
- Only the first 500 KiB are parsed (RFC 9309 section 2.5 minimum).
- Crawl-delay is not in the RFC; it is honoured anyway (capped by the caller).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

ROBOTS_MAX_BYTES = 500 * 1024


@dataclass
class Group:
    agents: list = field(default_factory=list)
    rules: list = field(default_factory=list)  # (allow: bool, pattern: str)
    crawl_delay: float | None = None


@dataclass
class Robots:
    groups: list = field(default_factory=list)
    sitemaps: list = field(default_factory=list)
    mode: str = "rules"  # "rules" | "allow_all" | "disallow_all"

    @classmethod
    def allow_all(cls) -> "Robots":
        return cls(mode="allow_all")

    @classmethod
    def disallow_all(cls) -> "Robots":
        return cls(mode="disallow_all")

    def _groups_for(self, agent: str) -> list:
        token = _agent_token(agent)
        mine = [g for g in self.groups if token in g.agents]
        return mine or [g for g in self.groups if "*" in g.agents]

    def crawl_delay(self, agent: str) -> float | None:
        delays = [g.crawl_delay for g in self._groups_for(agent) if g.crawl_delay is not None]
        return max(delays) if delays else None

    def is_allowed(self, agent: str, url_or_path: str) -> bool:
        if self.mode == "allow_all":
            return True
        path = _path_of(url_or_path)
        if path == "/robots.txt":
            return True
        if self.mode == "disallow_all":
            return False
        best_len, best_allow = -1, True
        for g in self._groups_for(agent):
            for allow, pattern in g.rules:
                if _match(pattern, path):
                    n = len(pattern)
                    if n > best_len or (n == best_len and allow and not best_allow):
                        best_len, best_allow = n, allow
        return best_allow


def _agent_token(value: str) -> str:
    """'UtilityActorsBot/1.0 (+https://...)' -> 'utilityactorsbot'. RFC 9309 matches the product token only
    (letters, '_' and '-'), case-insensitively; '*' stays '*'."""
    m = re.match(r"\s*(\*|[A-Za-z_-]+)", value)
    return m.group(1).lower() if m else value.strip().lower()


def _path_of(url_or_path: str) -> str:
    if url_or_path.startswith("/"):
        p = urlsplit("http://x" + url_or_path)
    else:
        p = urlsplit(url_or_path)
    path = p.path or "/"
    return path + ("?" + p.query if p.query else "")


def _norm(s: str) -> str:
    """Compare paths decoded, so /a%20b and '/a b' match (RFC 9309 2.2.2: octets are compared percent-decoded)."""
    return unquote(s)


_cache: dict = {}


def _match(pattern: str, path: str) -> bool:
    rx = _cache.get(pattern)
    if rx is None:
        anchored = pattern.endswith("$")
        body = pattern[:-1] if anchored else pattern
        rx = re.compile("".join(".*" if c == "*" else re.escape(c) for c in _norm(body)) + ("$" if anchored else ""), re.S)
        _cache[pattern] = rx
    return rx.match(_norm(path)) is not None


def parse(text: str) -> Robots:
    """Parse robots.txt text. Unknown lines are ignored; rules before any user-agent line are ignored (RFC 9309)."""
    text = text[:ROBOTS_MAX_BYTES]
    robots, current, last_was_agent = Robots(), None, False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key, value = key.strip().lower(), value.strip()
        if key in ("user-agent", "useragent", "user agent"):
            if current is None or not last_was_agent:
                current = Group()
                robots.groups.append(current)
            current.agents.append(_agent_token(value))
            last_was_agent = True
            continue
        if key == "sitemap":
            if value:
                robots.sitemaps.append(value)
            continue  # sitemap lines do not end a user-agent block
        last_was_agent = False
        if current is None:
            continue
        if key in ("allow", "disallow"):
            if value:  # an empty Disallow means "nothing disallowed": no rule
                current.rules.append((key == "allow", value if value.startswith(("/", "*")) else "/" + value))
        elif key == "crawl-delay":
            try:
                d = float(value)
                if d >= 0:
                    current.crawl_delay = d
            except ValueError:
                pass
    return robots


def from_response(status: int | None, body: bytes | None) -> Robots:
    """Map a robots.txt fetch result to rules. status None = network error / unreachable."""
    if status is None or status >= 500:
        return Robots.disallow_all()
    if 400 <= status < 500:
        return Robots.allow_all()
    if 200 <= status < 300:
        return parse((body or b"")[:ROBOTS_MAX_BYTES].decode("utf-8", "replace"))
    return Robots.disallow_all()  # 3xx left over after redirects were followed: treat as unreachable
