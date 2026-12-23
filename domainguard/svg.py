"""Plain server-rendered SVG charts (no JavaScript). Every text value is XML-escaped."""
from __future__ import annotations

from html import escape

PASS, FAIL, LINE = "#2da44e", "#cf222e", "#1f6feb"


def dmarc_bars(daily: list, width: int = 640, height: int = 180) -> str:
    """Stacked bars per day: DMARC pass (green) and fail (red) message volumes."""
    if not daily:
        return '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="40" role="img" aria-label="No DMARC data">' \
               '<text x="0" y="24" font-size="13">No DMARC aggregate reports yet.</text></svg>' % width
    pad_l, pad_b, pad_t = 48, 22, 8
    top = max(int(d["total"] or 0) for d in daily) or 1
    n = len(daily)
    bw = max(2.0, (width - pad_l) / n * 0.8)
    step = (width - pad_l) / n
    ph = height - pad_b - pad_t
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" role="img" '
           f'aria-label="DMARC pass and fail volume per day">',
           f'<text x="0" y="{pad_t + 10}" font-size="11">{top}</text>',
           f'<text x="0" y="{height - pad_b}" font-size="11">0</text>',
           f'<line x1="{pad_l - 4}" y1="{height - pad_b}" x2="{width}" y2="{height - pad_b}" stroke="#999"/>']
    for i, d in enumerate(daily):
        x = pad_l + i * step
        p, f = int(d["pass"] or 0), int(d["fail"] or 0)
        hp, hf = ph * p / top, ph * f / top
        y0 = height - pad_b
        label = escape(f'{d["day"]}: {p} pass, {f} fail')
        out.append(f'<g><title>{label}</title>'
                   f'<rect x="{x:.1f}" y="{y0 - hp:.1f}" width="{bw:.1f}" height="{hp:.1f}" fill="{PASS}"/>'
                   f'<rect x="{x:.1f}" y="{y0 - hp - hf:.1f}" width="{bw:.1f}" height="{hf:.1f}" fill="{FAIL}"/></g>')
    for i in sorted({0, n - 1}):
        out.append(f'<text x="{pad_l + i * step:.1f}" y="{height - 6}" font-size="10">'
                   f'{escape(str(daily[i]["day"])[5:])}</text>')
    out.append("</svg>")
    return "".join(out)


def score_line(points: list, width: int = 240, height: int = 48) -> str:
    """Score history (0-100), oldest first."""
    pts = [p for p in points if isinstance(p, int)]
    if len(pts) < 2:
        return ""
    step = width / (len(pts) - 1)
    coords = " ".join(f"{i * step:.1f},{height - 2 - (height - 4) * v / 100:.1f}" for i, v in enumerate(pts))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" role="img" '
            f'aria-label="Score history"><polyline fill="none" stroke="{LINE}" stroke-width="2" points="{coords}"/></svg>')
