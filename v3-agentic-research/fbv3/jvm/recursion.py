"""Conservative identities for source-located JVM stack exhaustion."""
from __future__ import annotations


def cycle(frames):
    """Return the dominant repeated call cycle, independent of its rotation."""
    values = [tuple(frame) for frame in frames[:2048]]
    best, selected = (0, 0), None
    for period in range(1, min(64, len(values) // 3) + 1):
        matched = 0
        for index in range(period, len(values)):
            matched = matched + 1 if values[index] == values[index - period] else 0
            span = matched + period
            if matched < 2 * period or span < max(12, len(values) // 2):
                continue
            score = (span, -period)
            if score < best:
                continue
            candidate = values[index - span + 1:index - span + 1 + period]
            canonical = min(tuple(candidate[offset:] + candidate[:offset]) for offset in range(period))
            if score > best or score == best and (selected is None or canonical < selected):
                best, selected = score, canonical
    return [list(frame) for frame in selected] if selected else []
