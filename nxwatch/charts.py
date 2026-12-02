"""Small server-side SVG charts, so the image needs no JavaScript chart library."""

from html import escape
from math import ceil, floor, log10

W, H = 800, 290
LEFT, RIGHT, TOP, BOTTOM = 96, 780, 36, 240


def _nice_step(span: float, ticks: int = 4) -> float:
    if span <= 0:
        return 1
    raw = span / ticks
    mag = 10 ** floor(log10(raw))
    for m in (1, 2, 2.5, 5, 10):
        if raw <= m * mag:
            return m * mag
    return 10 * mag


def _fmt(v: float) -> str:
    return f"{int(round(v)):,}"


def line_chart(points, label: str) -> str:
    """points: list of (x_label, value). Returns an inline SVG string."""
    if not points:
        return ""
    values = [v for _, v in points]
    lo, hi = min(values), max(values)
    if hi - lo < 4:
        lo, hi = lo - 2, hi + 2
    step = max(1, _nice_step(hi - lo))
    y0 = floor(lo / step) * step
    y1 = ceil(hi / step) * step
    if y1 == y0:
        y1 = y0 + step

    def y(v):
        return BOTTOM - (v - y0) / (y1 - y0) * (BOTTOM - TOP)

    n = len(points)

    def x(i):
        return (LEFT + RIGHT) / 2 if n == 1 else LEFT + 20 + i * (RIGHT - LEFT - 40) / (n - 1)

    parts = [
        f'<svg viewBox="0 0 {W} {H + 10}" class="chart" role="img" aria-label="{escape(label)}">',
        '<g class="grid">',
    ]
    ticks = []
    t = y0
    while t <= y1 + step / 2:
        ticks.append(t)
        t += step
    for t in ticks:
        parts.append(f'<line x1="{LEFT}" y1="{y(t):.1f}" x2="{RIGHT}" y2="{y(t):.1f}"/>')
    parts.append("</g><g class='axis' text-anchor='end'>")
    for t in ticks:
        parts.append(f'<text x="{LEFT - 10}" y="{y(t) + 4:.1f}">{_fmt(t)}</text>')
    parts.append("</g><g class='axis' text-anchor='middle'>")
    every = max(1, ceil(n / 8))
    for i, (lab, _) in enumerate(points):
        if i % every == 0 or i == n - 1:
            parts.append(f'<text x="{x(i):.1f}" y="{BOTTOM + 32}">{escape(lab)}</text>')
    parts.append("</g>")
    coords = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, (_, v) in enumerate(points))
    parts.append(f'<polyline class="line" points="{coords}"/>')
    for i, (lab, v) in enumerate(points):
        parts.append(
            f'<circle class="dot" cx="{x(i):.1f}" cy="{y(v):.1f}" r="5"><title>{escape(lab)}: {_fmt(v)}</title></circle>'
        )
    if n <= 6:
        parts.append("<g class='values' text-anchor='middle'>")
        for i, (_, v) in enumerate(points):
            parts.append(f'<text x="{x(i):.1f}" y="{y(v) - 12:.1f}">{_fmt(v)}</text>')
        parts.append("</g>")
    parts.append("</svg>")
    return "".join(parts)


def bar_chart(items, label: str) -> str:
    """items: list of (x_label, became_free, registered)."""
    if not items:
        return ""
    top = max(max(a, b) for _, a, b in items) or 1
    step = max(1, _nice_step(top))
    y1 = ceil(top / step) * step

    def y(v):
        return BOTTOM - v / y1 * (BOTTOM - TOP)

    n = len(items)
    group = (RIGHT - LEFT) / n
    bar = min(60, group * 0.36)
    parts = [
        f'<svg viewBox="0 0 {W} {H + 10}" class="chart" role="img" aria-label="{escape(label)}">',
        '<g class="grid">',
    ]
    ticks = []
    t = 0
    while t <= y1 + step / 2:
        ticks.append(t)
        t += step
    for t in ticks:
        parts.append(f'<line x1="{LEFT}" y1="{y(t):.1f}" x2="{RIGHT}" y2="{y(t):.1f}"/>')
    parts.append("</g><g class='axis' text-anchor='end'>")
    for t in ticks:
        parts.append(f'<text x="{LEFT - 10}" y="{y(t) + 4:.1f}">{_fmt(t)}</text>')
    parts.append("</g>")
    every = max(1, ceil(n / 8))
    for i, (lab, free, reg) in enumerate(items):
        cx = LEFT + group * (i + 0.5)
        for j, (v, cls) in enumerate(((free, "bar-free"), (reg, "bar-reg"))):
            bx = cx - bar - 2 if j == 0 else cx + 2
            h = max(BOTTOM - y(v), 2 if v else 0)
            parts.append(
                f'<rect class="{cls}" x="{bx:.1f}" y="{BOTTOM - h:.1f}" width="{bar:.1f}" height="{h:.1f}" rx="3">'
                f'<title>{escape(lab)}: {_fmt(v)}</title></rect>'
            )
            if n <= 8:
                parts.append(
                    f'<text class="bar-value" text-anchor="middle" x="{bx + bar / 2:.1f}" y="{BOTTOM - h - 8:.1f}">{_fmt(v)}</text>'
                )
        if i % every == 0 or i == n - 1:
            parts.append(
                f'<text class="axis-label" text-anchor="middle" x="{cx:.1f}" y="{BOTTOM + 32}">{escape(lab)}</text>'
            )
    parts.append("</svg>")
    return "".join(parts)
