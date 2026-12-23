"""Small offline charts of recorded coverage samples."""

from __future__ import annotations

import math
from html import escape


def render(target: dict) -> str:
    from fbv3.report.progress import duration
    samples = target.get("history") or []
    def series(key):
        return [(float(item["t"]), float(item[key])) for item in samples
                if all(type(item.get(field)) in (int, float) and math.isfinite(item[field])
                       and item[field] >= 0 for field in ("t", key))]
    points = series("functions_covered")
    label = "Measured functions"
    if len(points) < 2:
        points, label = series("edges"), "Instrumented edges"
    if len(points) < 2:
        return ""
    first, last = points[0], points[-1]
    ceiling = max(1, max(value for _, value in points))
    span = max(1, last[0] - first[0])
    line = " ".join(f"{8 + (at-first[0])*344/span:.1f},{82-value*72/ceiling:.1f}" for at, value in points)
    name = escape(str(target.get("name") or "Target"), quote=True)
    detail = f"{int(first[1]):,} to {int(last[1]):,} · {duration(last[0] - first[0])} recorded"
    return ('<figure class="coverage-trend"><figcaption><strong>' + name + '</strong><span>' + label
        + '</span></figcaption><svg viewBox="0 0 360 92" role="img" aria-label="' + name + ': '
        + escape(label + ', ' + detail, quote=True) + '"><title>' + escape(detail)
        + '</title><path d="M8 82H352" class="trend-axis"/><polyline points="' + line
        + '" class="trend-line"/></svg><div class="trend-labels"><span>' + duration(first[0])
        + '</span><strong>' + f'{int(last[1]):,}' + '</strong><span>' + duration(last[0])
        + '</span></div></figure>')
