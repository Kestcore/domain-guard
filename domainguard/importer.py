"""Bulk domain import from CSV or plain text. CSV: a header row with a `domain` column (also accepted: `name`,
`hostname`, `url`) and an optional `dkim_selectors` column (selectors separated by spaces or ';').
Text: one domain per line, '#' starts a comment. URLs and upper case are normalised; invalid lines are reported."""
from __future__ import annotations

import csv
import io

from .runner import SELECTOR_RE, norm_domain

MAX_IMPORT = 5000
DOMAIN_COLUMNS = ("domain", "name", "hostname", "url", "website")


def parse_import(text: str) -> dict:
    """-> {'domains': [...unique, in order], 'selectors': {domain: [...]}, 'invalid': [(line_no, value)...]}"""
    text = text.lstrip("﻿")
    lines = text.splitlines()
    first = lines[0] if lines else ""
    out = {"domains": [], "selectors": {}, "invalid": []}
    rows = []
    if "," in first or ";" in first or "\t" in first:
        try:
            dialect = csv.Sniffer().sniff(first, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.reader(io.StringIO(text), dialect)
        header = [h.strip().lower() for h in next(reader, [])]
        col = next((header.index(c) for c in DOMAIN_COLUMNS if c in header), None)
        scol = header.index("dkim_selectors") if "dkim_selectors" in header else None
        start = 2
        if col is None:            # no header: first column, first row is data
            col, start = 0, 1
            reader = csv.reader(io.StringIO(text), dialect)
        for i, row in enumerate(reader, start):
            if not row or not any(c.strip() for c in row):
                continue
            val = (row[col] if col < len(row) else "").strip()
            if not val:
                continue
            sels = row[scol] if scol is not None and scol < len(row) else ""
            rows.append((i, val, sels))
    else:
        for i, line in enumerate(lines, 1):
            val = line.split("#", 1)[0].strip()
            if val:
                rows.append((i, val, ""))
    for i, val, sels in rows:
        d = norm_domain(val)
        if d is None:
            out["invalid"].append((i, val[:100]))
            continue
        if d not in out["domains"]:
            if len(out["domains"]) >= MAX_IMPORT:
                out["invalid"].append((i, "limit reached"))
                continue
            out["domains"].append(d)
        sl = [s for s in sels.replace(";", " ").split() if SELECTOR_RE.match(s)][:20]
        if sl:
            out["selectors"][d] = sl
    return out
