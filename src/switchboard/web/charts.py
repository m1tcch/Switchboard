"""Small server-rendered SVG charts (no JavaScript). Light surface; status colours from the reference palette.

Each mark carries a <title> (native hover tooltip) and values are drawn as text, so nothing depends on colour.
"""

from __future__ import annotations

import math
from html import escape

INK, INK2, GRID, AXIS, SERIES = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#257de0"
STATUS_COLORS = {"succeeded": "#0aac23", "failed": "#dc3c3d", "refused": "#f18a59",
                 "pending_approval": "#fbb315", "queued": "#fbb315", "running": "#fbb315", "checking": "#fbb315",
                 "cancelled": "#9c9c9c"}
FONT = 'font-family="system-ui, sans-serif" font-size="12"'


def _empty(title: str) -> str:
    return (f'<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 360 60" width="100%">'
            f'<title>{escape(title)}</title><text x="8" y="34" {FONT} fill="{INK2}">No data</text></svg>')


def _fmt(v: float) -> str:
    return f"{v:,.0f}" if float(v).is_integer() else f"{v:,.2f}"


def _short(label: str, n: int = 18) -> str:
    return label if len(label) <= n else label[:n] + "…"


def bar(series: list[tuple[str, float]], title: str) -> str:
    """Horizontal bars, one series: label left, value at the bar end."""
    if not series:
        return _empty(title)
    label_w, bar_w, row_h, val_w = 150, 180, 26, 60  # label_w fits 18 chars at 12px
    top = max((v for _, v in series), default=0) or 1
    h = row_h * len(series) + 8
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 {label_w + bar_w + val_w} {h}" '
           f'width="100%"><title>{escape(title)}</title>']
    for i, (label, v) in enumerate(series):
        y = 4 + i * row_h
        w = max(2.0, bar_w * v / top) if v else 0
        out.append(f'<g><title>{escape(str(label))}: {_fmt(v)}</title>'
                   f'<text x="{label_w - 8}" y="{y + 16}" text-anchor="end" {FONT} fill="{INK}">'
                   f'{escape(_short(str(label)))}</text>'
                   f'<rect x="{label_w}" y="{y + 5}" width="{w:.1f}" height="14" rx="4" fill="{SERIES}"/>'
                   f'<text x="{label_w + w + 6:.1f}" y="{y + 16}" {FONT} fill="{INK2}">{_fmt(v)}</text></g>')
    out.append(f'<line x1="{label_w}" x2="{label_w}" y1="0" y2="{h}" stroke="{AXIS}"/></svg>')
    return "".join(out)


def stacked_time(buckets: list[dict], keys: list[str]) -> str:
    """Stacked columns per time bucket (e.g. hourly query counts by status) with a text legend."""
    title = "Queries over time by status"
    if not buckets:
        return _empty(title)
    plot_h, col_w, gap, left, bottom, legend_h = 140, 18, 6, 34, 34, 22
    totals = [sum(b.get(k, 0) for k in keys) for b in buckets]
    top = max(totals) or 1
    w = left + len(buckets) * (col_w + gap) + 10
    width = max(w, 360)
    h = legend_h + plot_h + bottom
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 {width} {h}" width="100%">'
           f'<title>{title}</title>']
    label_every = max(math.ceil(62 / (col_w + gap)), math.ceil(len(buckets) / 8))  # a label is ~60px wide
    x = left
    for k in keys:  # legend: swatch + name, identity never colour-alone
        out.append(f'<rect x="{x}" y="4" width="10" height="10" rx="2" fill="{STATUS_COLORS.get(k, SERIES)}"/>'
                   f'<text x="{x + 14}" y="13" {FONT} fill="{INK2}">{escape(k)}</text>')
        x += 14 + 7 * len(k) + 14
    base_y = legend_h + plot_h
    out.append(f'<line x1="{left}" x2="{width - 4}" y1="{base_y}" y2="{base_y}" stroke="{AXIS}"/>'
               f'<text x="{left - 6}" y="{legend_h + 10}" text-anchor="end" {FONT} fill="{INK2}">{top}</text>'
               f'<text x="{left - 6}" y="{base_y}" text-anchor="end" {FONT} fill="{INK2}">0</text>')
    for i, b in enumerate(buckets):
        cx, y = left + i * (col_w + gap) + gap, base_y
        for k in keys:
            n = b.get(k, 0)
            if not n:
                continue
            hh = plot_h * n / top
            out.append(f'<rect x="{cx}" y="{y - hh + 1:.1f}" width="{col_w}" height="{max(hh - 2, 1):.1f}" rx="2" '
                       f'fill="{STATUS_COLORS.get(k, SERIES)}"><title>{escape(b["bucket"])} {escape(k)}: {n}</title></rect>')
            y -= hh
        if i % label_every == 0:
            out.append(f'<text x="{cx}" y="{base_y + 14}" {FONT} fill="{INK2}">{escape(b["bucket"][5:13].replace("T", " "))}h</text>')
    out.append("</svg>")
    return "".join(out)
