"""A small stdlib-only DNS client (RFC 1035 wire format) with timeouts, plus an RFC 8484 DNS-over-HTTPS fallback.

Default ('system'): UDP (TCP retry when truncated) straight to the container's own recursive resolver
(/etc/resolv.conf). If the very first query of the run fails on every server for transport reasons (port 53 blocked,
nothing answering), the run switches once to DoH at Cloudflare. 'cloudflare' / 'google' use DoH from the start.
DoH connects to the provider's fixed anycast IPs (pinned, no extra DNS lookup), verifies the certificate for the
provider's host name, and is not routed through the page Fetcher (no robots.txt or per-host delays apply to it).

Why not dnspython: it would add a pinned dependency that tools/check_env.py requires in the test Python. The
record types needed are few: A, AAAA, MX, NS, CAA, TXT, CNAME, DS, DNSKEY.
DNSSEC: the AD bit is requested (RFC 6840 5.7) and reported; signatures are not validated here. Resolver.validates()
asks once per run for a known-signed control name, so 'validated' is only reported when the resolver validates at all.

Time limits: per-query timeout, a per-domain wall-clock budget (start_domain), and fail-fast after two consecutive
queries that timed out, so a domain with a dead name server cannot eat the whole run.
"""
from __future__ import annotations

import http.client
import os
import random
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "DNSKEY": 48, "CAA": 257}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
FALLBACK_RESOLVERS = ("1.1.1.1", "8.8.8.8")
DOH_PROVIDERS = {"cloudflare": ("cloudflare-dns.com", ("1.1.1.1", "1.0.0.1")),
                 "google": ("dns.google", ("8.8.8.8", "8.8.4.4"))}
DNSSEC_CONTROL_NAME = "isc.org"      # DNSSEC-signed since 2010; a validating resolver sets AD for it
MAX_MSG = 65535


class DnsFailure(Exception):
    """The resolver could not be asked or gave no usable answer (timeout, SERVFAIL, garbage). Never a finding."""


@dataclass
class Answer:
    rcode: str
    records: list = field(default_factory=list)   # parsed rdata of the asked type (str, tuple or dict)
    ad: bool = False                              # resolver says it validated with DNSSEC

    @property
    def exists(self) -> bool:
        return self.rcode == "NOERROR"


def encode_name(name: str) -> bytes:
    name = name.rstrip(".")
    out = b""
    for label in name.split(".") if name else []:
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError("bad label")
        out += bytes([len(raw)]) + raw
    if len(out) > 254:
        raise ValueError("name too long")
    return out + b"\x00"


def build_query(name: str, rtype: str, qid: int) -> bytes:
    # RD (recursion desired) + AD (ask the resolver to report DNSSEC validation); one question; EDNS0 OPT, 1232 bytes
    header = struct.pack(">HHHHHH", qid, 0x0120, 1, 0, 0, 1)
    opt = b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)
    return header + encode_name(name) + struct.pack(">HH", TYPES[rtype], 1) + opt


def _read_name(msg: bytes, pos: int) -> tuple:
    labels, jumped, end = [], False, pos
    for _ in range(128):
        if pos >= len(msg):
            raise ValueError("name out of range")
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        kind = n & 0xC0
        if kind == 0xC0:
            if pos + 1 >= len(msg):
                raise ValueError("bad pointer")
            ptr = ((n & 0x3F) << 8) | msg[pos + 1]
            if not jumped:
                end = pos + 2
            jumped = True
            if ptr >= pos:
                raise ValueError("forward pointer")
            pos = ptr
            continue
        if kind:                                   # 0x40 / 0x80: reserved / obsolete label types (RFC 6891)
            raise ValueError("reserved label type")
        if pos + 1 + n > len(msg):
            raise ValueError("label out of range")
        labels.append(msg[pos + 1: pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    else:
        raise ValueError("name loop")
    return ".".join(labels).lower(), (end if jumped else pos)


def _rdata(msg: bytes, rtype: int, start: int, length: int):
    data = msg[start: start + length]
    if rtype == 1 and length == 4:
        return socket.inet_ntop(socket.AF_INET, data)
    if rtype == 28 and length == 16:
        return socket.inet_ntop(socket.AF_INET6, data)
    if rtype in (2, 5):
        return _read_name(msg, start)[0]
    if rtype == 15:
        return (struct.unpack(">H", data[:2])[0], _read_name(msg, start + 2)[0])
    if rtype == 16:
        parts, i = [], 0
        while i < len(data):
            n = data[i]
            parts.append(data[i + 1: i + 1 + n])
            i += 1 + n
        return b"".join(parts).decode("utf-8", "replace")
    if rtype == 257 and length >= 2:
        n = data[1]
        return {"flags": data[0], "tag": data[2: 2 + n].decode("ascii", "replace").lower(),
                "value": data[2 + n:].decode("utf-8", "replace")}
    if rtype == 43 and length >= 4:
        tag, alg, dtype = struct.unpack(">HBB", data[:4])
        return {"keyTag": tag, "algorithm": alg, "digestType": dtype}
    if rtype == 48 and length >= 4:
        flags, _, alg = struct.unpack(">HBB", data[:4])
        return {"flags": flags, "algorithm": alg}
    return data.hex()


def parse_response(msg: bytes, qid: int, rtype: str, name: str | None = None) -> tuple:
    """-> (Answer, truncated). Raises ValueError for malformed messages, a wrong ID, or a question that is not the one
    asked (name, type, class IN), so a stray or spoofed packet cannot answer a different question."""
    if len(msg) < 12:
        raise ValueError("short message")
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    if rid != qid or not flags & 0x8000:
        raise ValueError("not our answer")
    pos = 12
    want = TYPES[rtype]
    if name is not None and qd != 1:
        raise ValueError("question count")
    for _ in range(qd):
        qname, pos = _read_name(msg, pos)
        if pos + 4 > len(msg):
            raise ValueError("truncated question")
        qtype, qclass = struct.unpack(">HH", msg[pos: pos + 4])
        pos += 4
        if name is not None and (qname != name.lower().rstrip(".") or qtype != want or qclass != 1):
            raise ValueError("question mismatch")
    records = []
    for _ in range(an):
        _, pos = _read_name(msg, pos)
        if pos + 10 > len(msg):
            raise ValueError("truncated record")
        t, _cls, _ttl, ln = struct.unpack(">HHIH", msg[pos: pos + 10])
        pos += 10
        if pos + ln > len(msg):
            raise ValueError("truncated rdata")
        if t == want:
            records.append(_rdata(msg, t, pos, ln))
        pos += ln
    ans = Answer(RCODES.get(flags & 0xF, f"RCODE{flags & 0xF}"), records, bool(flags & 0x0020))
    return ans, bool(flags & 0x0200)


def system_resolvers(path: str = "/etc/resolv.conf") -> list:
    try:
        with open(path, encoding="utf-8") as f:
            ns = [ln.split()[1] for ln in f if ln.strip().startswith("nameserver") and len(ln.split()) > 1]
    except OSError:
        ns = []
    return ns[:3] or list(FALLBACK_RESOLVERS)


def udp_tcp_transport(server: str, packet: bytes, timeout: float, tcp: bool = False, port: int = 53) -> bytes:
    """UDP: the socket is connect()ed (the kernel drops datagrams from other sources) and packets with another ID are
    ignored until the timeout, so one stray datagram cannot end the wait."""
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    if not tcp:
        end = time.monotonic() + timeout
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.connect((server, port))
            s.settimeout(timeout)
            s.send(packet)
            while True:
                left = end - time.monotonic()
                if left <= 0:
                    raise TimeoutError("no matching answer")
                s.settimeout(left)
                data = s.recv(MAX_MSG)
                if len(data) >= 12 and data[:2] == packet[:2]:
                    return data
    with socket.create_connection((server, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(struct.pack(">H", len(packet)) + packet)
        head = _recv_exact(s, 2)
        return _recv_exact(s, struct.unpack(">H", head)[0])


def _recv_exact(s, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise OSError("closed")
        buf += chunk
    return buf


class _PinnedDoH(http.client.HTTPSConnection):
    def __init__(self, host, ip, timeout):
        super().__init__(host, 443, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def doh_transport(host: str, connection=_PinnedDoH):
    """RFC 8484 POST of the wire-format query to https://<host>/dns-query, TCP to the pinned provider IP `server`."""
    def send(server: str, packet: bytes, timeout: float, tcp: bool = False) -> bytes:
        conn = connection(host, server, timeout)
        try:
            conn.request("POST", "/dns-query", body=packet,
                         headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"})
            resp = conn.getresponse()
            body = resp.read(MAX_MSG + 1)
            ctype = (resp.getheader("content-type") or "").split(";")[0].strip().lower()
            if resp.status != 200 or ctype != "application/dns-message" or len(body) > MAX_MSG:
                raise OSError(f"DoH HTTP {resp.status}")
            return body
        except http.client.HTTPException as e:
            raise OSError(type(e).__name__) from e
        finally:
            conn.close()
    send.doh = True
    return send


class Resolver:
    """query(name, type) -> Answer. Raises DnsFailure (never for NXDOMAIN/NODATA: those are answers).
    Caches per run; refuses more than `max_queries` per run."""

    def __init__(self, mode: str = "system", servers=None, transport=None, timeout: float = 4.0, tries: int = 2,
                 max_queries: int = 3000, clock=time.monotonic, doh_factory=doh_transport) -> None:
        self.mode, self.timeout, self.tries, self.max_queries, self.clock = mode, timeout, tries, max_queries, clock
        self.doh_factory = doh_factory
        if mode in DOH_PROVIDERS:
            self._use_doh(mode)
        else:
            self.servers = list(servers or system_resolvers())
            self.transport = transport or udp_tcp_transport
            self.transport_name = "direct"
        self.queries = 0
        self.answered = 0                 # queries that got a usable answer (0 = fallback still possible)
        self.deadline = None
        self.consecutive_timeouts = 0
        self._cache: dict = {}
        self._validates = "unknown"
        self._rand = random.Random(os.urandom(8))

    def _use_doh(self, provider: str, fallback: bool = False) -> None:
        host, ips = DOH_PROVIDERS[provider]
        self.servers, self.transport = list(ips), self.doh_factory(host)
        self.transport_name = f"doh-{provider}" + ("-fallback" if fallback else "")

    def start_domain(self, budget_s: float) -> None:
        """Per-domain wall-clock budget for all of its queries; also resets the fail-fast counter."""
        self.deadline = self.clock() + budget_s
        self.consecutive_timeouts = 0

    def validates(self):
        """True/False: does the resolver set AD for a known-signed name? None when that could not be asked."""
        if self._validates == "unknown":
            saved, self.deadline = self.deadline, None
            saved_t, self.consecutive_timeouts = self.consecutive_timeouts, 0
            try:
                self._validates = self.query(DNSSEC_CONTROL_NAME, "A").ad
            except DnsFailure:
                self._validates = None
            finally:
                self.deadline, self.consecutive_timeouts = saved, saved_t
        return self._validates

    def query(self, name: str, rtype: str) -> Answer:
        key = (name.lower().rstrip("."), rtype)
        if key in self._cache:
            return self._cache[key]
        try:
            ans = self._ask(key)
        except DnsFailure as e:
            if self.answered == 0 and self.mode == "system" and getattr(e, "transport_only", False):
                self._use_doh("cloudflare", fallback=True)
                self.consecutive_timeouts = 0
                ans = self._ask(key)
            else:
                raise
        self.answered += 1
        self._cache[key] = ans
        return ans

    def _ask(self, key) -> Answer:
        if self.consecutive_timeouts >= 2:
            raise DnsFailure("DNS skipped for this domain after two consecutive timeouts.")
        last, transport_only, timed_out = "no resolver answered", True, False
        for attempt in range(self.tries):
            left = None if self.deadline is None else self.deadline - self.clock()
            if left is not None and left <= 0:
                raise DnsFailure("DNS time budget for this domain used up.")
            if self.queries >= self.max_queries:
                raise DnsFailure("DNS query limit for this run reached.")
            server = self.servers[attempt % len(self.servers)]
            qid = self._rand.randrange(65536)
            try:
                packet = build_query(key[0], key[1], qid)
            except (ValueError, UnicodeError):
                raise DnsFailure("Not a valid domain name.")
            self.queries += 1
            t = self.timeout if left is None else max(0.2, min(self.timeout, left))
            try:
                raw = self.transport(server, packet, t)
                ans, tc = parse_response(raw, qid, key[1], key[0])
                if tc:
                    raw = self.transport(server, packet, t, tcp=True)
                    ans, _ = parse_response(raw, qid, key[1], key[0])
            except TimeoutError:
                last, timed_out = "timeout", True
                continue
            except (OSError, ValueError, struct.error) as e:
                last = f"resolver error ({type(e).__name__})"
                continue
            transport_only = False
            if ans.rcode in ("NOERROR", "NXDOMAIN"):
                self.consecutive_timeouts = 0
                return ans
            last = f"resolver answered {ans.rcode}"
        if timed_out and transport_only:
            self.consecutive_timeouts += 1
        err = DnsFailure(f"DNS lookup of {key[1]} failed: {last}.")
        err.transport_only = transport_only
        raise err
