"""Coverage comparisons shared by terminal, offline HTML and Markdown reports."""


def tables(targets):
    rows = []
    for target in targets:
        item = (target.get("coverage_comparison") or {}).get("seed_replay")
        if not item:
            continue
        for metric, entry in [("Functions", item), ("Branches", item.get("branches"))]:
            if not entry:
                continue
            pct, pp = entry.get("relative_pct"), entry.get("percentage_points")
            rows.append((target.get("name") or target.get("harness"), metric, entry["before"], entry["after"],
                         f'{entry["delta"]:+d}', f"{pct:+.2f}%" if pct is not None else "n/a",
                         f"{pp:+.2f}" if pp is not None else "n/a"))
    if rows:
        yield ("Agent seed replay", ("Target", "Metric", "Other", "Union", "Delta", "Change", "Gap (pp)"), rows,
               "Coverage from other global inputs and their union with direct agent seeds. "
               "Other inputs can include mutations of agent seeds.")

    rows = []
    for target in targets:
        for rec in target.get("breakthroughs") or ():
            counts = rec.get("functions") or {}
            branches = rec.get("branches") or {}
            rows.append((target.get("name") or target.get("harness"), rec["number"], rec["seed_count"],
                         counts.get("before", "-"), counts.get("after", "-"), counts.get("delta", "-"),
                         branches.get("delta", "-"), (f'{len(rec["reproduced"])}/{len(rec.get("reproduced_branches", []))}'
                         if "reproduced" in rec else "-")))
    if rows:
        yield ("Breaker coverage history", ("Target", "#", "Seeds", "Before", "After", "+Fn", "+Br", "Replay"), rows,
               "Changes in functions and branch sides during each attempt include concurrent fuzzing. "
               "Replay shows new functions/branch sides hit by that attempt's seeds alone. A dash means unmeasured.")


def notes(targets):
    for target in targets:
        name = target.get("name") or target.get("harness")
        comp = target.get("coverage_comparison") or {}
        if comp.get("error"):
            yield f"{name} coverage comparison incomplete ({comp['error']})."
