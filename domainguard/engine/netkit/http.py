"""Polite HTTP GET for public resources: robots.txt on every hop, per-host delay, size caps, SSRF guard with the
connection pinned to the checked IP, a total deadline per request, no cookies, no logins, no proxies, no JavaScript. Blocking (http.client); call it via asyncio.to_thread from async code.

The network is reached only through `transport`, so tests inject a fake and never touch the internet.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
import zlib
from dataclasses import dataclass, field
import http.client
import ssl
from urllib.error import URLError
from urllib.parse import urljoin, urlsplit

from . import robots as robotslib
from .errors import UtilError, redact_url
from .limits import MAX_FETCH_BYTES, MAX_REDIRECTS, MAX_REQUESTS_PER_RUN

AGENT_TOKEN = "UtilityActorsBot"   # robots.txt product token. FOUNDER: rename before publishing if you like (README too).
INFO_URL = "https://apify.com/store"  # FOUNDER: replace with your Store profile URL after publishing.
RETRY_STATUSES = (429, 503)
MAX_RETRY_AFTER = 30.0


@dataclass
class RawResponse:
    status: int
    headers: dict = field(default_factory=dict)   # lower-case keys
    body: bytes = b""
    truncated: bool = False                       # the server sent more than max_bytes
    elapsed_ms: int = 0                           # time spent in the transport (politeness waits excluded)


@dataclass
class Response:
    url: str
    final_url: str
    status: int
    headers: dict
    body: bytes

    @property
    def content_type(self) -> str:
        return (self.headers.get("content-type") or "").split(";")[0].strip().lower()

    @property
    def charset(self) -> str | None:
        for part in (self.headers.get("content-type") or "").split(";")[1:]:
            k, _, v = part.partition("=")
            if k.strip().lower() == "charset" and v.strip():
                return v.strip().strip('"').lower()
        return None


REQUEST_DEADLINE = 60.0   # seconds for one request, connect + headers + whole body (slow-drip servers)
READ_CHUNK = 64 * 1024


class _PinnedHTTP(http.client.HTTPConnection):
    """Connects to the IP address that was checked, never re-resolving the host name (closes the DNS-rebinding gap
    between the SSRF check and the connection). The Host header still carries the host name."""

    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Same for TLS: TCP to the checked IP, certificate verified and SNI sent for the host name."""

    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def read_body(resp, max_bytes: int, deadline: float, now=time.monotonic) -> tuple:
    """Read at most max_bytes (+1 to detect overflow) before `deadline`. -> (bytes, truncated)."""
    buf = bytearray()
    while len(buf) <= max_bytes:
        if now() > deadline:
            raise TimeoutError("request deadline exceeded")
        chunk = resp.read(min(READ_CHUNK, max_bytes + 1 - len(buf)))
        if not chunk:
            break
        buf += chunk
    return bytes(buf[:max_bytes]), len(buf) > max_bytes


def pinned_transport(url: str, headers: dict, timeout: float, max_bytes: int, ip: str | None = None,
                     deadline: float | None = None, method: str = "GET") -> RawResponse:
    """Real network transport (http.client, no redirects followed, no proxies, no cookies). Raises OSError.
    `method` is GET or HEAD (a HEAD response has no body)."""
    p = urlsplit(url)
    deadline = deadline if deadline is not None else time.monotonic() + REQUEST_DEADLINE
    port = p.port or (443 if p.scheme == "https" else 80)
    per_op = max(0.1, min(timeout, deadline - time.monotonic()))
    cls = _PinnedHTTPS if p.scheme == "https" else _PinnedHTTP
    conn = cls(p.hostname, port, ip or p.hostname, per_op)
    try:
        path = (p.path or "/") + ("?" + p.query if p.query else "")
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        body, truncated = read_body(resp, max_bytes, deadline)
        return RawResponse(resp.status, hdrs, body, truncated)
    finally:
        conn.close()


# IPv6 ranges that embed an IPv4 address and can reach it through a translator: NAT64 (64:ff9b::/96, also the local-use
# 64:ff9b:1::/48), IPv4-compatible (::/96, deprecated) and 6to4 (2002::/16). Python counts some of them as global.
TRANSLATED_V6 = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "::/96", "2002::/16"))


def default_resolver(host: str) -> list:
    return [ai[4][0] for ai in socket.getaddrinfo(host, None)]


def resolve_public(url: str, resolver=default_resolver) -> tuple:
    """-> (host, ip). Only http(s) URLs whose host resolves exclusively to public addresses. Blocks localhost,
    private, link-local (cloud metadata) and reserved ranges. The returned ip is the one to connect to."""
    try:
        p = urlsplit(url)
        p.port
    except ValueError:
        raise UtilError("invalid_url", "The URL is not valid.")
    if p.scheme not in ("http", "https") or not p.hostname:
        raise UtilError("invalid_url", "Only http:// and https:// URLs are supported.")
    if p.username or p.password:
        raise UtilError("invalid_url", "URLs with a user name or password are not supported (no logins).")
    host = p.hostname
    try:
        addrs = [host] if _is_ip(host) else resolver(host)
    except (OSError, UnicodeError):
        raise UtilError("dns_error", f"Could not resolve {host}.")
    if not addrs:
        raise UtilError("dns_error", f"Could not resolve {host}.")
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast or any(ip in n for n in TRANSLATED_V6):
            raise UtilError("blocked_address", f"{host} resolves to a non-public address; refused.")
    return host, addrs[0].split("%")[0]


def check_public_url(url: str, resolver=default_resolver) -> str:
    return resolve_public(url, resolver)[0]


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _origin(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc.rsplit('@', 1)[-1]}".lower()


def decode_body(raw: RawResponse, max_bytes: int) -> bytes:
    """Undo gzip/deflate with a cap on the OUTPUT size (decompression bombs). Identity otherwise."""
    enc = (raw.headers.get("content-encoding") or "identity").lower().strip()
    if enc in ("identity", ""):
        return raw.body
    if enc not in ("gzip", "x-gzip", "deflate"):
        raise UtilError("unsupported_encoding", f"Unsupported Content-Encoding {enc!r}.")
    d = zlib.decompressobj(16 + zlib.MAX_WBITS if "gzip" in enc else zlib.MAX_WBITS)
    try:
        out = d.decompress(raw.body, max_bytes + 1)
    except zlib.error:
        raise UtilError("bad_encoding", "The response body could not be decompressed.")
    if len(out) > max_bytes or d.unconsumed_tail:
        raise UtilError("too_large", f"The response is larger than the {max_bytes // (1024 * 1024)} MB limit.")
    return out


class Fetcher:
    def __init__(self, transport=pinned_transport, resolver=default_resolver, sleep=time.sleep, clock=time.monotonic,
                 agent_token: str = AGENT_TOKEN, version: str = "0.1", min_delay: float = 1.0,
                 max_crawl_delay: float = 10.0, max_requests: int = MAX_REQUESTS_PER_RUN, timeout: float = 30.0,
                 deadline: float = REQUEST_DEADLINE,
                 respect_robots: bool = True) -> None:
        self.transport, self.resolver, self.sleep, self.clock = transport, resolver, sleep, clock
        self.agent_token = agent_token
        self.user_agent = f"Mozilla/5.0 (compatible; {agent_token}/{version}; +{INFO_URL})"
        self.min_delay, self.max_crawl_delay = min_delay, max_crawl_delay
        self.max_requests, self.timeout, self.deadline = max_requests, timeout, deadline
        self.respect_robots = respect_robots  # always True in the Actors; False only for unit tests of other parts
        self.requests = 0
        self._count_lock = threading.Lock()   # several worker threads may share one Fetcher
        self._origin_locks: dict = {}
        self._robots: dict = {}
        self._last: dict = {}

    # ------------------------------------------------------------------ low level
    def _wait_turn(self, key: str, delay: float) -> None:
        """Serialise the politeness wait per origin, so worker threads that meet on one origin (e.g. via redirects)
        still keep the delay between them."""
        with self._count_lock:
            lock = self._origin_locks.setdefault(key, threading.Lock())
        with lock:
            self._wait_turn_locked(key, delay)

    def _wait_turn_locked(self, key: str, delay: float) -> None:
        """Politeness between two PAGE requests to one origin (robots.txt fetches use their own key, so they do not
        delay or block the first page). A site asking for more than max_crawl_delay gets exactly one page."""
        last = self._last.get(key)
        if last is not None:
            if delay > self.max_crawl_delay:
                raise UtilError("crawl_delay_too_long", f"{key} asks for {delay:g}s between requests (Crawl-delay); "
                                                        f"this Actor waits at most {self.max_crawl_delay:g}s, so it "
                                                        "fetched one page from this site and skips the rest.")
            wait = last + delay - self.clock()
            if wait > 0:
                self.sleep(wait)
        self._last[key] = self.clock()

    def _send(self, url: str, ip: str, max_bytes: int, accept: str, delay: float, key: str,
              method: str = "GET") -> RawResponse:
        attempts = 0
        while True:
            if self.requests >= self.max_requests:
                raise UtilError("request_budget", f"Request limit of {self.max_requests} per run reached.")
            self._wait_turn(key, delay)
            with self._count_lock:
                self.requests += 1
            attempts += 1
            headers = {"User-Agent": self.user_agent, "Accept": accept, "Accept-Encoding": "gzip"}
            extra = {"method": method} if method != "GET" else {}   # transports written for GET only keep working
            t0 = time.perf_counter()
            try:
                raw = self.transport(url, headers, self.timeout, max_bytes, ip=ip,
                                     deadline=time.monotonic() + self.deadline, **extra)
            except TimeoutError:
                raise UtilError("timeout", f"{redact_url(url)} did not answer completely within {self.deadline:g}s.")
            except (OSError, URLError, ValueError, http.client.HTTPException) as e:
                raise UtilError("network_error", f"Could not connect to {redact_url(url)} ({type(e).__name__}).")
            raw.elapsed_ms = round((time.perf_counter() - t0) * 1000)
            if raw.status in RETRY_STATUSES and attempts == 1:   # at most ONE retry
                ra = _retry_after(raw.headers.get("retry-after"))
                if ra is not None and ra <= MAX_RETRY_AFTER:
                    self.sleep(ra)
                    continue
            return raw

    def robots_for(self, url: str) -> robotslib.Robots:
        origin = _origin(url)
        if origin in self._robots:
            return self._robots[origin]
        target, status, body = origin + "/robots.txt", None, b""
        try:
            for _ in range(MAX_REDIRECTS + 1):
                _, ip = resolve_public(target, self.resolver)
                raw = self._send(target, ip, robotslib.ROBOTS_MAX_BYTES, "text/plain,*/*;q=0.1", self.min_delay,
                                 _origin(target) + " robots.txt")
                if 300 <= raw.status < 400 and raw.headers.get("location"):
                    target = urljoin(target, raw.headers["location"])
                    continue
                status = raw.status
                body = decode_body(raw, robotslib.ROBOTS_MAX_BYTES * 4) if 200 <= raw.status < 300 else b""
                break
        except UtilError as e:
            if e.code in ("request_budget", "blocked_address"):
                raise
            status = None   # unreachable: RFC 9309 says assume complete disallow
        rules = robotslib.from_response(status, body)
        self._robots[origin] = rules
        return rules

    def _delay_for(self, url: str) -> float:
        cd = self.robots_for(url).crawl_delay(self.agent_token) if self.respect_robots else None
        return max(self.min_delay, cd or 0.0)

    # ------------------------------------------------------------------ public
    def allowed(self, url: str) -> bool:
        return (not self.respect_robots) or self.robots_for(url).is_allowed(self.agent_token, url)

    def fetch(self, url: str, max_bytes: int = MAX_FETCH_BYTES, accept: str = "*/*") -> Response:
        """GET a public URL. Raises UtilError (robots_disallowed, http_error, too_large, timeout, ...). Every hop is
        resolved once, checked, and connected to by that checked IP; redirects are re-checked against robots.txt."""
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            _, ip = resolve_public(current, self.resolver)
            if not self.allowed(current):
                raise UtilError("robots_disallowed", f"robots.txt of {_origin(current)} does not allow {self.agent_token} "
                                                     f"to fetch {redact_url(current)}; skipped.")
            raw = self._send(current, ip, max_bytes, accept, self._delay_for(current), _origin(current))
            if 300 <= raw.status < 400:
                loc = raw.headers.get("location")
                if not loc:
                    raise UtilError("http_error", f"HTTP {raw.status} without a Location header.")
                current = urljoin(current, loc)
                continue
            if raw.status >= 400:
                raise UtilError("http_error", f"HTTP {raw.status} for {redact_url(current)}.")
            if raw.truncated:
                raise UtilError("too_large", f"The response is larger than the {max_bytes // (1024 * 1024)} MB limit.")
            body = decode_body(raw, max_bytes)
            return Response(url, current, raw.status, raw.headers, body)
        raise UtilError("too_many_redirects", f"More than {MAX_REDIRECTS} redirects.")

    def follow(self, url: str, method: str = "GET", max_hops: int = MAX_REDIRECTS, max_bytes: int = MAX_FETCH_BYTES,
               accept: str = "*/*", head_fallback: bool = True) -> "Chain":
        """Follow redirects one hop at a time and report every hop. Like fetch(), each hop is resolved once, checked
        against the SSRF rules and robots.txt, rate-limited per origin and connected to by the checked IP. Unlike
        fetch(), 4xx/5xx answers and redirect loops are results, not errors, and bodies are not decompressed.
        method HEAD: a HEAD answered with HEAD_FALLBACK_STATUSES is retried once as GET (servers that mishandle HEAD).
        Raises UtilError with `.hops` (the hops done so far) for robots_disallowed, blocked_address, timeout, ..."""
        hops: list = []
        current, seen = url, set()
        try:
            while True:
                if current in seen:
                    return Chain(hops, None, current, loop=True)
                seen.add(current)
                if len(hops) > max_hops:
                    raise UtilError("too_many_redirects", f"More than {max_hops} redirects.")
                _, ip = resolve_public(current, self.resolver)
                if not self.allowed(current):
                    raise UtilError("robots_disallowed", f"robots.txt of {_origin(current)} does not allow "
                                                         f"{self.agent_token} to fetch {redact_url(current)}; skipped.")
                used = method
                raw = self._send(current, ip, max_bytes if used == "GET" else 0, accept, self._delay_for(current),
                                 _origin(current), method=used)
                if used == "HEAD" and head_fallback and raw.status in HEAD_FALLBACK_STATUSES:
                    used = "GET"
                    raw = self._send(current, ip, max_bytes, accept, self._delay_for(current), _origin(current))
                loc = raw.headers.get("location") if 300 <= raw.status < 400 and raw.status != 304 else None
                nxt = urljoin(current, loc.strip()) if loc and loc.strip() else None
                hops.append(Hop(current, raw.status, nxt, used, raw.elapsed_ms))
                if nxt is None:
                    return Chain(hops, raw, current)
                current = nxt
        except UtilError as e:
            e.hops = hops
            raise


HEAD_FALLBACK_STATUSES = (400, 403, 405, 500, 501)


@dataclass
class Hop:
    url: str
    status: int
    location: str | None     # absolute URL of the next hop (redirects only)
    method: str
    time_ms: int


@dataclass
class Chain:
    hops: list
    final: RawResponse | None    # None when a loop was detected
    final_url: str
    loop: bool = False


def _retry_after(value) -> float | None:
    if value is None:
        return 5.0
    try:
        return max(0.0, float(str(value).strip()))
    except ValueError:
        return None  # HTTP-date form: do not retry
