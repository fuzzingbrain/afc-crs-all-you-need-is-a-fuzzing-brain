"""Independent, single-input LLVM measurements for runtime guidance."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import time
from pathlib import Path

from fbv3.fuzz.coverage import NON_PROJECT, _plain_name

SUMMARY_VERSION = 2


def source_name(value: str) -> str:
    return value.replace("\\", "/").removeprefix("/src/").removeprefix("./")


def summarize(data: dict, *, version: int = 1) -> dict:
    """Version 1 remains reproducible for previously saved evidence."""
    if type(version) is not int or version not in (1, SUMMARY_VERSION):
        raise ValueError("unsupported exact-input coverage summary version")
    features: set[str] = set()
    spans: dict[str, set[tuple[int, int]]] = {}
    for unit in data.get("data", []):
        for item in unit.get("files", []):
            filename = item.get("filename", "")
            if not filename or any(part in filename for part in NON_PROJECT):
                continue
            name = source_name(filename)
            segments = item.get("segments", [])
            for segment, following in zip(segments, segments[1:]):
                if len(segment) < 6 or not segment[3] or segment[2] <= 0 or segment[5]:
                    continue
                start = int(segment[0])
                end = int(following[0]) - (int(following[1]) == 1)
                if end >= start:
                    spans.setdefault(name, set()).add((start, end))
        for fn in unit.get("functions", []):
            files = fn.get("filenames") or []
            if not files or any(part in files[0] for part in NON_PROJECT):
                continue
            name = source_name(files[0])
            symbol = _plain_name(fn.get("name", ""), files[0])
            if fn.get("count", 0) > 0:
                features.add(json.dumps(["function", name, symbol], separators=(",", ":")))
            for region in fn.get("regions", []):
                if len(region) >= 8 and region[7] == 0 and region[5] == 0 and region[4] > 0:
                    features.add(json.dumps(["region", name, *region[:4]], separators=(",", ":")))
            for branch in fn.get("branches", []):
                if len(branch) >= 9 and branch[6] == 0:
                    for direction in (4, 5):
                        if branch[direction] > 0:
                            features.add(json.dumps(["branch", name, *branch[:4], direction - 4], separators=(",", ":")))
            if version >= 2:
                # LLVM assigns a separate file ID to each macro expansion,
                # including repeated expansions of the same header. Retain
                # the compiled function and IDs to keep these features distinct.
                for kind, entries, file_at, expansion_at in (
                        ("region", fn.get("regions", []), 5, 6),
                        ("branch", fn.get("branches", []), 6, 7)):
                    for entry in entries:
                        if len(entry) < (8 if kind == "region" else 9):
                            continue
                        file_id, expanded_id = int(entry[file_at]), int(entry[expansion_at])
                        if (not (file_id or expanded_id) or not 0 <= file_id < len(files)
                                or any(part in files[file_id] for part in NON_PROJECT)):
                            continue
                        filename = source_name(files[file_id])
                        suffix = [str(fn.get("name", "")), file_id, expanded_id]
                        if kind == "region":
                            if entry[7] == 0 and entry[4] > 0:
                                features.add(json.dumps([kind, filename, *entry[:4], *suffix], separators=(",", ":")))
                        else:
                            for direction in (4, 5):
                                if entry[direction] > 0:
                                    features.add(json.dumps([kind, filename, *entry[:4], direction - 4, *suffix],
                                                            separators=(",", ":")))
    return {"features": sorted(features), "lines": {k: [list(span) for span in sorted(v)] for k, v in sorted(spans.items())}}


def location_hit(evidence: dict, location: dict) -> bool:
    name, line = source_name(location.get("file", "")), int(location.get("line", 0))
    return bool(line and any(start <= line <= end for start, end in evidence.get("lines", {}).get(name, [])))


def merge_line_spans(spans) -> list[list[int]]:
    """Compact a union of covered lines without bridging an uncovered line."""
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return merged


def _branch_records(data: dict, location: dict) -> dict[tuple, dict]:
    selected, line = source_name(location["file"]), int(location["line"])
    records = {}
    for unit in data.get("data", []):
        for function in unit.get("functions", []):
            files = function.get("filenames") or []
            if not files:
                continue
            # LLVM gives each macro invocation its own virtual file ID. Follow
            # only the expansion regions rooted at the requested source line;
            # matching the macro's filename would merge unrelated invocations.
            expansions, reachable = {}, {}
            for region in function.get("regions", []):
                if len(region) < 8 or region[7] != 1:
                    continue
                source, target = int(region[5]), int(region[6])
                if not (0 <= source < len(files) and 0 <= target < len(files)):
                    continue
                expansions.setdefault(source, []).append(target)
                if source_name(files[source]) == selected and region[0] <= line <= region[2]:
                    reachable.setdefault(target, {"file": selected, "start": list(region[:2]), "end": list(region[2:4])})
            pending = list(reachable)
            for source in pending:
                for target in expansions.get(source, ()):
                    if target not in reachable:
                        reachable[target] = reachable[source]
                        pending.append(target)
            for branch in function.get("branches", []):
                if len(branch) < 9:
                    continue
                file_id = int(branch[6])
                if not 0 <= file_id < len(files):
                    continue
                filename = source_name(files[file_id])
                direct = filename == selected and branch[0] <= line <= branch[2]
                if direct or file_id in reachable:
                    key = (str(function.get("name", "")), *map(int, branch[:8]))
                    records[key] = {} if direct else {"file": filename, "expansion_at": reachable[file_id]}
    return records


def normalize_branch_goal(value: dict) -> dict:
    """Identify one measured LLVM expression and requested direction."""
    fields = {"function", "start", "end", "side", "file_id", "expanded_file_id"}
    if (not isinstance(value, dict) or set(value) - fields
            or not isinstance(value.get("function"), str) or not 1 <= len(value["function"]) <= 4096
            or value.get("side") not in ("true", "false")):
        raise ValueError("branch_goal needs the measured function, start, end, and true/false side")
    for key in ("start", "end"):
        coordinates = value.get(key)
        if (not isinstance(coordinates, (list, tuple)) or len(coordinates) != 2
                or any(type(item) is not int or item < 1 for item in coordinates)):
            raise ValueError("branch_goal coordinates must be two positive LLVM line/column numbers")
    if tuple(value["end"]) < tuple(value["start"]):
        raise ValueError("branch_goal ends before it starts")
    ids = {key:value.get(key, 0) for key in ("file_id", "expanded_file_id")}
    if any(type(item) is not int or item < 0 for item in ids.values()):
        raise ValueError("branch_goal expansion identities must be nonnegative integers")
    return {"function":value["function"], "start":list(value["start"]), "end":list(value["end"]),
            "side":value["side"], **ids}


def branch_observation(data: dict, location: dict, goal: dict) -> dict:
    goal = normalize_branch_goal(goal)
    identity = (goal["function"], *goal["start"], *goal["end"], goal["file_id"], goal["expanded_file_id"])
    matches = [item for item in _branch_records(data, location) if (*item[:5], *item[7:]) == identity]
    if len(matches) != 1:
        raise ValueError("branch_goal does not identify one unambiguous measured branch; copy its identity from read_seed_cov")
    record = matches[0]
    if min(record[5:7]) < 0:
        raise ValueError("measured LLVM branch counts must be nonnegative")
    count = record[5 if goal["side"] == "true" else 6]
    return {"goal":goal, "true_count":record[5], "false_count":record[6], "count":count, "taken":count > 0}


def branches_at(data: dict, location: dict, *, limit: int = 16) -> dict:
    """Return raw LLVM counts per compiled function, including unexecuted sides."""
    selected, line = source_name(location["file"]), int(location["line"])
    records = _branch_records(data, location)
    # A frequently expanded macro can have hundreds of compiled instances.
    # Put the instances executed by this input ahead of linked but idle code.
    ordered = sorted(records, key=lambda value:(not any(value[5:7]),value[1:5],value[0],value[7:],value[5:7]))
    maximum = max(1,min(64,int(limit)))
    return {"file":selected, "line":line, "complete":len(ordered)<=maximum, "records":[
        {"function":item[0], "start":list(item[1:3]), "end":list(item[3:5]),
         "true_count":item[5], "false_count":item[6],
         **({"file_id":item[7], "expanded_file_id":item[8]} if any(item[7:]) else {}), **records[item]}
        for item in ordered[:maximum]]}


def measure(ws, *, binary: str, input_path: str, expected_input_sha256: str,
            timeout_s: int = 30) -> tuple[dict, str]:
    """One process, one input, fresh profile. Never mix in the empty corpus."""
    from fbv3.config import ConfigError
    from fbv3.locks import file_lock
    if not re.fullmatch(r"[0-9a-f]{64}", expected_input_sha256):
        raise ValueError("single-input coverage requires its expected SHA-256")
    deadline = time.monotonic() + timeout_s
    try:
        lock = getattr(ws, "coverage_lock_name", ".fbv3-export.lock")
        with file_lock(Path(ws.root) / "coverage" / lock, "single-input coverage", wait_s=timeout_s):
            remaining = int(deadline - time.monotonic())
            if remaining < 5:
                return {}, "single-input coverage budget exhausted waiting for an export"
            return _measure(ws, binary=binary, input_path=input_path,
                            expected_input_sha256=expected_input_sha256, timeout_s=remaining)
    except (ConfigError, OSError) as exc:
        return {}, "single-input coverage lock failed: " + str(exc)


def _measure(ws, *, binary: str, input_path: str, expected_input_sha256: str,
             timeout_s: int) -> tuple[dict, str]:
    timeout_s = max(5, int(timeout_s))
    q = shlex.quote
    script = f"""set -eu
export PATH=/ws/out/llvm:$PATH
p=$(mktemp -d /tmp/fbv3-seed-cov.XXXXXXXX)
trap 'rm -rf "$p"' EXIT
cp -- {q(input_path)} "$p/input"
check_input() {{
  actual=$(sha256sum <"$p/input")
  [ "${{actual%% *}}" = {q(expected_input_sha256)} ] || {{ echo "single-input coverage input changed" >&2; exit 1; }}
}}
check_input
chmod 400 "$p/input"
export LLVM_PROFILE_FILE="$p/%p.profraw"
timeout -k 1 {max(1, timeout_s // 3)} {q(binary)} -runs=1 "$p/input" >"$p/run.log" 2>&1 || {{ cat "$p/run.log" >&2; exit 1; }}
check_input
llvm-profdata merge -num-threads=1 -sparse "$p"/*.profraw -o "$p/merged.profdata"
llvm-cov export -num-threads=1 -skip-expansions -Xdemangler=c++filt -instr-profile="$p/merged.profdata" {q(binary)}
"""
    started = time.monotonic()
    result = ws.exec(["bash", "-lc", script], timeout=timeout_s)
    if result.returncode:
        return {}, f"single-input coverage failed ({result.returncode}): {result.stderr.decode(errors='replace')[-1500:]}"
    try:
        data = json.loads(result.stdout)
        if data.get("type") != "llvm.coverage.json.export":
            raise ValueError("unexpected LLVM export type")
        evidence = summarize(data, version=SUMMARY_VERSION)
    except (ValueError, TypeError, AttributeError) as exc:
        return {}, f"invalid single-input coverage: {exc}"
    evidence.update(summary_version=SUMMARY_VERSION, input_sha256=expected_input_sha256,
                    measured_at=time.time(), duration_s=round(time.monotonic() - started, 3),
                    export_sha256=hashlib.sha256(result.stdout).hexdigest())
    if runner := getattr(ws, "coverage_runner", None):
        evidence["runner"] = runner
    return {"evidence": evidence, "export": result.stdout}, ""
