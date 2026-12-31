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
    label_w, bar_w, row_h, val_w = 190, 170, 26, 60  # label_w fits 24 chars at 12px
    top = max((v for _, v in series), default=0) or 1
    h = row_h * len(series) + 8
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 {label_w + bar_w + val_w} {h}" '
           f'width="100%"><title>{escape(title)}</title>']
    for i, (label, v) in enumerate(series):
        y = 4 + i * row_h
        w = max(2.0, bar_w * v / top) if v else 0
        out.append(f'<g><title>{escape(str(label))}: {_fmt(v)}</title>'
                   f'<text x="{label_w - 8}" y="{y + 16}" text-anchor="end" {FONT} fill="{INK}">'
                   f'{escape(_short(str(label), 24))}</text>'
                   f'<rect x="{label_w}" y="{y + 5}" width="{w:.1f}" height="14" rx="4" fill="{SERIES}"/>'
                   f'<text x="{label_w + w + 6:.1f}" y="{y + 16}" {FONT} fill="{INK2}">{_fmt(v)}</text></g>')
    out.append(f'<line x1="{label_w}" x2="{label_w}" y1="0" y2="{h}" stroke="{AXIS}"/></svg>')
    return "".join(out)


def stacked_time(buckets: list[dict], keys: list[str]) -> str:
    """Stacked columns per time bucket (e.g. hourly query counts by status) with a text legend."""
    title = "Queries over time by status"
    if not buckets:
        return _empty(title)
    plot_h, left, bottom, legend_h, width = 140, 34, 34, 22, 460
    slot = (width - left - 10) / len(buckets)  # columns shrink to fit, so text stays a readable size
    col_w, gap = max(slot * 0.75, 1.5), slot * 0.25
    totals = [sum(b.get(k, 0) for k in keys) for b in buckets]
    top = max(totals) or 1
    h = legend_h + plot_h + bottom
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 {width} {h}" width="100%">'
           f'<title>{title}</title>']
    label_every = max(math.ceil(66 / slot), 1)  # a label is ~60px wide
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
        cx, y = left + i * slot + gap, base_y
        for k in keys:
            n = b.get(k, 0)
            if not n:
                continue
            hh = plot_h * n / top
            out.append(f'<rect x="{cx:.1f}" y="{y - hh + 1:.1f}" width="{col_w:.1f}" height="{max(hh - 2, 1):.1f}" rx="2" '
                       f'fill="{STATUS_COLORS.get(k, SERIES)}"><title>{escape(b["bucket"])} {escape(k)}: {n}</title></rect>')
            y -= hh
        if i % label_every == 0:
            lab = b["bucket"][5:] if len(b["bucket"]) == 10 else b["bucket"][5:13].replace("T", " ") + "h"
            out.append(f'<text x="{cx:.1f}" y="{base_y + 14}" {FONT} fill="{INK2}">{escape(lab)}</text>')
    out.append("</svg>")
    return "".join(out)


def _legend(keys: list[str], colors: dict, y: int = 4) -> tuple[list[str], int]:
    out, x = [], 8
    for k in keys:
        out.append(f'<rect x="{x}" y="{y}" width="10" height="10" rx="2" fill="{colors.get(k, SERIES)}"/>'
                   f'<text x="{x + 14}" y="{y + 9}" {FONT} fill="{INK2}">{escape(k)}</text>')
        x += 14 + 7 * len(k) + 14
    return out, x


def stacked_bar(rows: list[tuple[str, dict]], keys: list[str], title: str, colors: dict | None = None,
                money: bool = False) -> str:
    """Horizontal stacked bars (e.g. outcome per platform), legend on top, total at the bar end."""
    rows = [(lab, d) for lab, d in rows if sum(d.get(k, 0) for k in keys)]
    if not rows:
        return _empty(title)
    colors = colors or STATUS_COLORS
    fmt = (lambda v: f"${v:,.2f}") if money else _fmt
    label_w, bar_w, row_h, val_w, legend_h = 190, 170, 26, 70, 22
    top = max(sum(d.get(k, 0) for k in keys) for _, d in rows) or 1
    h = legend_h + row_h * len(rows) + 8
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 {label_w + bar_w + val_w} {h}" '
           f'width="100%"><title>{escape(title)}</title>']
    out += _legend(keys, colors)[0]
    for i, (label, d) in enumerate(rows):
        y, x = legend_h + 4 + i * row_h, float(label_w)
        out.append(f'<text x="{label_w - 8}" y="{y + 16}" text-anchor="end" {FONT} fill="{INK}">'
                   f'{escape(_short(str(label), 24))}</text>')
        for k in keys:
            v = d.get(k, 0)
            if not v:
                continue
            w = max(2.0, bar_w * v / top)
            out.append(f'<rect x="{x:.1f}" y="{y + 5}" width="{max(w - 2, 1):.1f}" height="14" rx="3" '
                       f'fill="{colors.get(k, SERIES)}"><title>{escape(str(label))} {escape(k)}: {fmt(v)}</title></rect>')
            x += w
        out.append(f'<text x="{x + 6:.1f}" y="{y + 16}" {FONT} fill="{INK2}">{fmt(sum(d.get(k, 0) for k in keys))}</text>')
    out.append(f'<line x1="{label_w}" x2="{label_w}" y1="{legend_h}" y2="{h}" stroke="{AXIS}"/></svg>')
    return "".join(out)


def line(points: list[tuple[str, float]], title: str, money: bool = False) -> str:
    """One series over time (e.g. cumulative cost): 2px line, a marker per point with a hover title."""
    if not points:
        return _empty(title)
    fmt = (lambda v: f"${v:,.2f}") if money else _fmt
    width, plot_h, left, top_pad, bottom = 360, 120, 52, 10, 30
    hi = max(v for _, v in points) or 1
    step = (width - left - 16) / max(len(points) - 1, 1)
    xy = [(left + i * step, top_pad + plot_h - plot_h * v / hi) for i, (_, v) in enumerate(points)]
    base = top_pad + plot_h
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" role="img" viewBox="0 0 {width} {base + bottom}" width="100%">'
           f'<title>{escape(title)}</title>'
           f'<line x1="{left}" x2="{width - 8}" y1="{base}" y2="{base}" stroke="{AXIS}"/>'
           f'<line x1="{left}" x2="{width - 8}" y1="{top_pad}" y2="{top_pad}" stroke="{GRID}"/>'
           f'<text x="{left - 6}" y="{top_pad + 4}" text-anchor="end" {FONT} fill="{INK2}">{fmt(hi)}</text>'
           f'<text x="{left - 6}" y="{base}" text-anchor="end" {FONT} fill="{INK2}">{fmt(0)}</text>',
           '<polyline fill="none" stroke="%s" stroke-width="2" points="%s"/>'
           % (SERIES, " ".join(f"{x:.1f},{y:.1f}" for x, y in xy))]
    every = max(1, math.ceil(len(points) / 5))
    for i, ((lab, v), (x, y)) in enumerate(zip(points, xy)):
        out.append(f'<g><title>{escape(lab)}: {fmt(v)}</title><circle cx="{x:.1f}" cy="{y:.1f}" r="8" fill="transparent"/>'
                   f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3" fill="{SERIES}"/></g>')
        if i % every == 0 and (len(points) - 1 - i) * step > 60 or i == len(points) - 1:
            short = lab[5:] if len(lab) == 10 else lab[5:13].replace("T", " ") + "h"
            anchor = "end" if i == len(points) - 1 and i else "middle"
            out.append(f'<text x="{x:.1f}" y="{base + 16}" text-anchor="{anchor}" {FONT} fill="{INK2}">{escape(short)}</text>')
    out.append(f'<text x="{xy[-1][0]:.1f}" y="{max(xy[-1][1] - 8, 10):.1f}" text-anchor="end" {FONT} fill="{INK}">'
               f'{fmt(points[-1][1])}</text></svg>')
    return "".join(out)
