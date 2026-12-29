"""Static SVG charts for the report (no chart library, nothing loaded from outside)."""

from __future__ import annotations

from html import escape

from tools.bench.measure import percentile

SURFACE, INK, MUTED, GRID = "#ffffff", "#191919", "#666666", "#e4e4e4"
BLUE, ORANGE = "#257de0", "#f47230"
W, LEFT, RIGHT, TOP = 760, 190, 40, 92


def _vi(value: float, digits: int = 1) -> str:
    return f"{value:.{digits}f}".replace(".", ",")


def _text(x: float, y: float, s: str, *, size: int = 13, color: str = INK, **kw: str) -> str:
    extra = "".join(f' {k.replace("_", "-")}="{v}"' for k, v in kw.items())
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{color}"{extra}>{escape(s)}</text>'
    )


def _page(height: int, title: str, subtitle: str, parts: list[str]) -> str:
    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {height}" width="{W}" '
            f'height="{height}" font-family="Segoe UI, Arial, sans-serif" role="img" '
            f'aria-label="{escape(title)}">',
            f'<rect width="{W}" height="{height}" fill="{SURFACE}"/>',
            _text(20, 30, title, size=17, font_weight="600"),
            _text(20, 51, subtitle, color=MUTED),
            *parts,
            "</svg>\n",
        ]
    )


def nice_step(top: float, ticks: int = 5) -> float:
    raw = max(top, 1e-9) / ticks
    power = 10.0 ** (len(str(int(raw))) - 1) if raw >= 1 else 1.0
    while raw < power:
        power /= 10
    return next(m * power for m in (1, 2, 5, 10) if m * power >= raw)


def _x_axis(top: float, y0: float, y1: float, unit: str) -> tuple[list[str], float]:
    """Vertical gridlines + tick labels; returns the value at the right edge."""
    step = nice_step(top)
    count = int(top / step) + 1
    edge = step * count
    digits = 0 if step >= 1 else (1 if step >= 0.1 else 2)
    parts = []
    for i in range(count + 1):
        x = LEFT + (W - LEFT - RIGHT) * i / count
        parts.append(f'<line x1="{x:.1f}" y1="{y0}" x2="{x:.1f}" y2="{y1}" stroke="{GRID}"/>')
        label = _vi(step * i, digits) + (f" {unit}" if i == count else "")
        parts.append(_text(x, y1 + 18, label, size=12, color=MUTED, text_anchor="middle"))
    return parts, edge


def _legend(items: list[tuple[str, str]], y: float) -> list[str]:
    parts, x = [], float(LEFT)
    for color, label in items:
        parts.append(f'<rect x="{x}" y="{y - 10}" width="12" height="12" rx="3" fill="{color}"/>')
        parts.append(_text(x + 18, y, label, color=MUTED))
        x += 40 + 8 * len(label)
    return parts


def bars(title: str, subtitle: str, rows: list[tuple[str, list[float]]]) -> str:
    """p50 and p95 of each series, in milliseconds."""
    row_h, bar = 52, 16
    y1 = TOP + row_h * len(rows)
    parts, edge = _x_axis(max(percentile(v, 95) for _, v in rows) * 1.08, TOP, y1, "ms")
    parts += _legend([(BLUE, "p50 (một nửa số lần)"), (ORANGE, "p95 (95% số lần)")], 76)
    scale = (W - LEFT - RIGHT) / edge
    for i, (name, values) in enumerate(rows):
        y = TOP + row_h * i + (row_h - 2 * bar - 2) / 2
        parts.append(_text(LEFT - 12, y + bar + 5, name, text_anchor="end"))
        for j, (p, color) in enumerate(((50, BLUE), (95, ORANGE))):
            v, by = percentile(values, p), y + j * (bar + 2)
            w = max(v * scale, 1.0)
            r = min(4.0, w)
            parts.append(
                f'<path d="M{LEFT} {by:.1f}h{w - r:.1f}q{r} 0 {r} {r}v{bar - 2 * r:.1f}'
                f'q0 {r} -{r} {r}h-{w - r:.1f}z" fill="{color}"/>'
            )
            parts.append(_text(LEFT + w + 6, by + 12.5, _vi(v, 2), size=12))
    parts.append(f'<line x1="{LEFT}" y1="{TOP}" x2="{LEFT}" y2="{y1}" stroke="{MUTED}"/>')
    return _page(y1 + 34, title, subtitle, parts)


def dots(title: str, subtitle: str, rows: list[tuple[str, list[float]]]) -> str:
    """Every sample as a dot, with a line at p50 and p95 of its row (milliseconds)."""
    row_h = 92
    y1 = TOP + row_h * len(rows)
    parts, edge = _x_axis(max(max(v) for _, v in rows) * 1.05, TOP, y1, "ms")
    scale = (W - LEFT - RIGHT) / edge
    for i, (name, values) in enumerate(rows):
        mid = TOP + row_h * i + 56
        parts.append(_text(LEFT - 12, mid + 4, name, text_anchor="end"))
        for j, v in enumerate(values):
            y = mid + ((j * 7) % 11 - 5) * 3  # fixed spread, only to keep dots apart
            parts.append(
                f'<circle cx="{LEFT + v * scale:.1f}" cy="{y}" r="4.5" fill="{BLUE}" '
                f'fill-opacity="0.8" stroke="{SURFACE}" stroke-width="1.5"/>'
            )
        p50, p95 = percentile(values, 50), percentile(values, 95)
        far = (p95 - p50) * scale > 90
        for p, v in ((50, p50), (95, p95)):
            x = LEFT + v * scale
            parts.append(
                f'<line x1="{x:.1f}" y1="{mid - 26}" x2="{x:.1f}" y2="{mid + 24}" '
                f'stroke="{INK}" stroke-width="1.5"/>'
            )
            if far:
                parts.append(
                    _text(x, mid - 32, f"p{p}: {_vi(v, 0)}", size=12, text_anchor="middle")
                )
        if not far:
            label = f"p50: {_vi(p50, 0)} · p95: {_vi(p95, 0)}"
            parts.append(_text(LEFT + p50 * scale, mid - 32, label, size=12))
    return _page(y1 + 34, title, subtitle, parts)


def lines(title: str, subtitle: str, series: list[tuple[str, list[float]]]) -> str:
    """CPU % per second; the series are named in the legend and at their last value."""
    height, y0 = 220, TOP
    y1, left = y0 + height, 60
    right = W - 110
    step = nice_step(max(max(v) for _, v in series) * 1.05, 4)
    count = int(max(max(v) for _, v in series) * 1.05 / step) + 1
    digits = 0 if step >= 1 else (1 if step >= 0.1 else 2)
    parts = []
    for i in range(count + 1):
        y = y1 - height * i / count
        parts.append(f'<line x1="{left}" y1="{y:.1f}" x2="{right}" y2="{y:.1f}" stroke="{GRID}"/>')
        label = f"{_vi(step * i, digits)}%"
        parts.append(_text(left - 8, y + 4, label, size=12, color=MUTED, text_anchor="end"))
    n = max(len(v) for _, v in series)

    def at(i: int, v: float) -> tuple[float, float]:
        return left + (right - left) * i / max(1, n - 1), y1 - height * v / (step * count)

    for i in range(0, n, 5):
        x = at(i, 0)[0]
        parts.append(_text(x, y1 + 18, str(i + 1), size=12, color=MUTED, text_anchor="middle"))
    parts.append(_text(right + 12, y1 + 18, "giây", size=12, color=MUTED))
    legend = _legend([(c, name) for (name, _), c in zip(series, (BLUE, ORANGE), strict=False)], 76)
    for (_, values), color in zip(series, (BLUE, ORANGE), strict=False):
        pts = " ".join("{:.1f},{:.1f}".format(*at(i, v)) for i, v in enumerate(values))
        parts.append(
            f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2" '
            'stroke-linejoin="round" stroke-linecap="round"/>'
        )
        x, y = at(len(values) - 1, values[-1])
        parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{color}" stroke="{SURFACE}" '
            'stroke-width="2"/>'
        )
    return _page(y1 + 34, title, subtitle, legend + parts)
