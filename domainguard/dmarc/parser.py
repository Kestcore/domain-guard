"""DMARC aggregate (RUA) report parsing, RFC 7489 appendix C (and the DMARCbis namespace).

Own small parser instead of parsedmarc (see README "Dependency decisions"): defusedxml with DTDs forbidden, hard
size caps against zip/gzip bombs, and our own alignment maths so the dashboard does not depend on the reporter's
<policy_evaluated> alone.

Safety caps (all per input file):
- compressed input at most MAX_INPUT bytes; decompressed XML at most MAX_XML bytes (read in chunks, never trusted
  from headers); expansion ratio at most MAX_RATIO; a zip holds at most MAX_ZIP_MEMBERS members and only the first
  .xml member is parsed; at most MAX_RECORDS <record> elements per report.
"""
from __future__ import annotations

import gzip
import io
import ipaddress
import zipfile
from datetime import datetime, timezone

from defusedxml import ElementTree as DET
from defusedxml.common import DefusedXmlException

from ..psl import org_domain

MAX_INPUT = 10 * 1024 * 1024
MAX_XML = 50 * 1024 * 1024
MAX_RATIO = 200
MAX_ZIP_MEMBERS = 5
MAX_RECORDS = 100_000
CHUNK = 64 * 1024


class ReportError(Exception):
    """A report that cannot be used. `code` is stable; the message never contains report content."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _read_capped(stream, limit: int, compressed_len: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = stream.read(CHUNK)
        if not chunk:
            break
        buf += chunk
        if len(buf) > limit:
            raise ReportError("too_large", f"Decompressed report exceeds {limit} bytes.")
        if compressed_len and len(buf) > max(1024 * 1024, compressed_len * MAX_RATIO):
            raise ReportError("zip_bomb", "Decompression ratio too high; refused.")
    return bytes(buf)


def extract_xml(data: bytes) -> bytes:
    """Raw bytes of one attachment/file (zip, gzip or plain XML) -> XML bytes. Raises ReportError."""
    if len(data) > MAX_INPUT:
        raise ReportError("too_large", f"Input exceeds {MAX_INPUT} bytes.")
    if data[:4] == b"PK\x03\x04":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            infos = zf.infolist()
        except (zipfile.BadZipFile, OSError, ValueError):
            raise ReportError("bad_archive", "Not a readable zip archive.")
        if len(infos) > MAX_ZIP_MEMBERS:
            raise ReportError("bad_archive", "Too many files in the zip archive.")
        xmls = [i for i in infos if i.filename.lower().endswith(".xml") and not i.is_dir()]
        if not xmls:
            raise ReportError("bad_archive", "No .xml file in the zip archive.")
        info = xmls[0]
        if info.file_size > MAX_XML:
            raise ReportError("too_large", f"Decompressed report exceeds {MAX_XML} bytes.")
        try:
            with zf.open(info) as fh:
                return _read_capped(fh, MAX_XML, len(data))
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, EOFError):
            raise ReportError("bad_archive", "The zip member could not be read.")
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
                return _read_capped(fh, MAX_XML, len(data))
        except (OSError, EOFError, gzip.BadGzipFile):
            raise ReportError("bad_archive", "Not a readable gzip file.")
    head = data.lstrip(b"\xef\xbb\xbf \t\r\n")[:1]
    if head == b"<":
        return data
    raise ReportError("unknown_format", "Not XML, zip or gzip.")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child(el, name):
    if el is None:
        return None
    for c in el:
        if _local(c.tag) == name:
            return c
    return None


def _children(el, name):
    return [c for c in el if _local(c.tag) == name] if el is not None else []


def _text(el, name, default=None, maxlen=255):
    c = _child(el, name)
    if c is None or c.text is None:
        return default
    t = c.text.strip()
    return t[:maxlen] if t else default


def _int(el, name, default=0, lo=0, hi=2 ** 40):
    t = _text(el, name)
    try:
        v = int(t)
    except (TypeError, ValueError):
        return default
    return v if lo <= v <= hi else default


def _domain(value):
    if not value:
        return None
    v = value.strip().lower().rstrip(".")
    return v if v and len(v) <= 253 and " " not in v else None


def aligned(auth_domain: str | None, from_domain: str | None, mode: str) -> bool:
    """RFC 7489 3.1: strict ('s') = exact match; relaxed (default) = same organizational domain."""
    a, f = _domain(auth_domain), _domain(from_domain)
    if not a or not f:
        return False
    if mode == "s":
        return a == f
    return org_domain(a) == org_domain(f)


def evaluate_record(rec: dict, adkim: str, aspf: str) -> dict:
    """Our own alignment from <auth_results>: dkim_aligned = some DKIM pass whose d= aligns with header_from;
    spf_aligned = SPF pass for the MAIL FROM domain (scope mfrom or unspecified) aligned with header_from;
    dmarc_pass = either."""
    hf = rec["header_from"]
    dkim_ok = any(d["result"] == "pass" and aligned(d["domain"], hf, adkim) for d in rec["dkim"])
    spf_ok = False
    for s in rec["spf"]:
        if s["scope"] not in (None, "mfrom"):
            continue
        dom = s["domain"] or rec["envelope_from"]
        if s["result"] == "pass" and aligned(dom, hf, aspf):
            spf_ok = True
    return {"dkim_aligned": dkim_ok, "spf_aligned": spf_ok, "dmarc_pass": dkim_ok or spf_ok}


def _ip(value):
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return None


def _mode(v):
    return "s" if (v or "").strip().lower() == "s" else "r"


def parse_aggregate(xml: bytes) -> dict:
    """XML bytes -> normalised report dict. Raises ReportError for anything that is not an aggregate report."""
    if len(xml) > MAX_XML:
        raise ReportError("too_large", f"Report exceeds {MAX_XML} bytes.")
    try:
        root = DET.fromstring(xml, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException:
        raise ReportError("unsafe_xml", "DTDs and entities are not allowed in reports.")
    except Exception:          # ParseError and friends; never echo the content
        raise ReportError("bad_xml", "The report is not well-formed XML.")
    if _local(root.tag) != "feedback":
        raise ReportError("not_aggregate", "Root element is not <feedback>; not a DMARC aggregate report.")
    meta, pol = _child(root, "report_metadata"), _child(root, "policy_published")
    if meta is None or pol is None:
        raise ReportError("not_aggregate", "Missing report_metadata or policy_published.")
    rng = _child(meta, "date_range")
    begin, end = _int(rng, "begin", None, 0, 2 ** 33), _int(rng, "end", None, 0, 2 ** 33)
    domain = _domain(_text(pol, "domain"))
    org, rid = _text(meta, "org_name", maxlen=200), _text(meta, "report_id", maxlen=200)
    if not (domain and org and rid and begin is not None and end is not None):
        raise ReportError("not_aggregate", "Missing domain, org_name, report_id or date range.")
    policy = {"domain": domain, "adkim": _mode(_text(pol, "adkim")), "aspf": _mode(_text(pol, "aspf")),
              "p": (_text(pol, "p") or "").lower() or None, "sp": (_text(pol, "sp") or "").lower() or None,
              "pct": _int(pol, "pct", 100, 0, 100)}
    records = []
    for i, r in enumerate(_children(root, "record")):
        if i >= MAX_RECORDS:
            raise ReportError("too_many_records", f"More than {MAX_RECORDS} records; refused.")
        row, ids, auth = _child(r, "row"), _child(r, "identifiers"), _child(r, "auth_results")
        pe = _child(row, "policy_evaluated")
        rec = {
            "source_ip": _ip(_text(row, "source_ip")),
            "count": _int(row, "count", 0, 0, 2 ** 31),
            "disposition": (_text(pe, "disposition") or "none").lower(),
            "reported_dkim": (_text(pe, "dkim") or "").lower() or None,
            "reported_spf": (_text(pe, "spf") or "").lower() or None,
            "header_from": _domain(_text(ids, "header_from")) or domain,
            "envelope_from": _domain(_text(ids, "envelope_from")),
            "dkim": [{"domain": _domain(_text(d, "domain")), "selector": _text(d, "selector", maxlen=63),
                      "result": (_text(d, "result") or "").lower()} for d in _children(auth, "dkim")],
            "spf": [{"domain": _domain(_text(s, "domain")), "scope": (_text(s, "scope") or "").lower() or None,
                     "result": (_text(s, "result") or "").lower()} for s in _children(auth, "spf")],
        }
        if rec["source_ip"] is None:
            continue
        rec.update(evaluate_record(rec, policy["adkim"], policy["aspf"]))
        records.append(rec)
    return {"org_name": org, "report_id": rid, "domain": domain, "begin": begin, "end": end,
            "day": datetime.fromtimestamp(begin, timezone.utc).date().isoformat(), "policy": policy,
            "records": records}


def parse_file(data: bytes) -> dict:
    return parse_aggregate(extract_xml(data))
