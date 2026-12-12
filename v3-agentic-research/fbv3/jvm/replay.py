"""Stable, resumable Jazzer replay shared by scans and offline collection."""
from __future__ import annotations

import json
import hashlib
import re
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fbv3.budget import BudgetExpired, remaining_timeout
from fbv3.config import ConfigError
from fbv3.fuzz.replay_status import failure_reason
from fbv3.jvm.evidence import FAULT_V1, digest, fault, fault_format, save, unclassified_exception
from fbv3.jvm.resource_verdict import resource_verdict

KINDS = ("crash", "timeout", "oom", "leak", "slow")


def records(campaign):
    try:
        value = json.loads((campaign / "findings.json").read_text())
        return value if isinstance(value, list) else []
    except (OSError, ValueError):
        return []


def observation(row, campaign, target_class, format):
    """Read a completed execution only if its saved bytes still match."""
    try:
        name = row["path"]
        if (not isinstance(name, str) or Path(name).name != name or name in ("", ".", "..")
                or (campaign / name).is_symlink() or type(row["exit_code"]) is not int
                or row.get("incomplete_reason") or digest(campaign / name) != row["sha256"]):
            return None
        output = (campaign / name).read_text(errors="replace")
        finding = fault(output, target_class, format=format)
        if not finding and failure_reason(output, row["exit_code"]):
            return None
        unknown = unclassified_exception(output, row["exit_code"]) if not finding else None
        if "unclassified_exception" in row and row["unclassified_exception"] != unknown:
            return None
        return finding, resource_verdict(output) if row["exit_code"] and not finding else "", unknown
    except (OSError, KeyError, TypeError, AttributeError):
        return None


def unused_log(campaign, sha, index):
    """Never overwrite diagnostics from a previous or interrupted execution."""
    base = f"replay-{sha}-{index}"
    name, attempt = base + ".log", 0
    while (campaign / name).exists() or (campaign / name).is_symlink():
        attempt += 1
        name = f"{base}-retry-{attempt}.log"
    return name


def complete(item, campaign, attempts, target_class="", format=FAULT_V1):
    if (attempts < 1 or item.get("status") not in ("needs_review", "not_reproduced", "resource_limit", "unclassified_fault")
            or not isinstance(item.get("replays"), list) or len(item["replays"]) != attempts):
        return False
    try:
        observed, resources, unknowns, paths = [], [], [], set()
        for row in item["replays"]:
            saved = observation(row, campaign, target_class, format)
            if saved is None or row["path"] in paths:
                return False
            paths.add(row["path"])
            finding, resource, unknown = saved
            observed.append(finding)
            resources.append(resource)
            if unknown:
                unknowns.append(unknown)
        stable = bool(observed[0]) and all(f and f["signature"] == observed[0]["signature"] for f in observed)
        resource = resources[0] if resources[0] and all(r == resources[0] for r in resources) else ""
        expected_status = "needs_review" if stable else "resource_limit" if resource else "unclassified_fault" if unknowns else "not_reproduced"
        if not unknowns and "resource_verdict" not in item and item.get("status") == "not_reproduced":
            expected_status = "not_reproduced"  # Older reports retained a completed negative replay.
        return (item.get("stable_replay") is stable and item.get("fault") == observed[0]
                and item["status"] == expected_status
                and item.get("unclassified_exceptions", []) == unknowns
                and ("resource_verdict" not in item or item["resource_verdict"] == resource))
    except (OSError, KeyError, TypeError, AttributeError):
        return False


def artifacts(campaign):
    result = {}
    for path in sorted((campaign / "crashes").glob("*")):
        if path.name.split("-", 1)[0] in KINDS and path.is_file() and not path.is_symlink():
            result.setdefault(digest(path), path)
    return result


def recorded_artifact(campaign, output):
    """Require an artifact identified by this execution, not an older saved input."""
    for name in reversed(re.findall(r"Test unit written to /campaign/crashes/([A-Za-z0-9_.-]+)(?:\s|$)", output)):
        path = campaign / "crashes" / name
        if name.split("-", 1)[0] in KINDS and path.is_file() and not path.is_symlink():
            return path
    return None


def priorities(campaign):
    """Use saved engine diagnostics only for scheduling, never as replay proof."""
    result, current = {}, 4
    try:
        with (campaign / "fuzzer.log").open(errors="replace") as stream:
            for line in stream:
                if "== Java Exception:" in line:
                    current = (0 if "FuzzerSecurityIssueCritical" in line else
                               1 if "FuzzerSecurityIssueHigh" in line else
                               2 if "FuzzerSecurityIssueMedium" in line else 3)
                match = re.search(r"Test unit written to /campaign/crashes/([A-Za-z0-9_.-]+)", line)
                if match:
                    name = match[1]
                    result[name] = min(current, result.get(name, 4))
                    current = 4
    except OSError:
        pass
    return result


def replay(root, campaign, recipe, store, execute, *, attempts, timeout_s, deadline=None,
           stopped=None, workers=1, retry_all=True, on_progress=None, stop_when=None):
    witnesses = {}
    from fbv3.jvm.poc_evidence import checked_probe
    try:
        runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
        cfg = {"recipe": recipe, "image": runtime["image"],
               "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()}
    except (OSError, ValueError, KeyError):
        cfg = None
    for path in (campaign / "probes").glob("*/witness.json"):
        if not cfg or path.is_symlink():
            continue
        try:
            witness = json.loads(path.read_text())
            vid = witness.get("vh_id", "")
            if not re.fullmatch(r"[0-9a-f]{12}", vid):
                continue
            expected = None
            verification = campaign / "hypotheses" / vid / "verification.json"
            if verification.is_file():
                value = json.loads(verification.read_text())
                if value.get("runtime_sha256") != cfg["runtime_sha256"] or value.get("vh_id") != vid:
                    continue
                expected = value.get("poc_signature", "")
            if actual := checked_probe(path, cfg, expected_signature=expected):
                witnesses.setdefault(actual["input_sha256"], []).append(actual)
        except (OSError, ValueError):
            continue
    inputs = artifacts(campaign)
    saved = {item["input_sha256"]: item for item in records(campaign) if isinstance(item, dict)
             and isinstance(item.get("input_sha256"), str)}
    hints, format = priorities(campaign), fault_format(recipe)
    pending = sorted(((sha, path) for sha, path in inputs.items() if retry_all or not complete(saved.get(sha, {}), campaign, attempts, recipe["target_class"], format)),
                     key=lambda pair: (hints.get(pair[1].name, 4), pair[0] not in witnesses, pair[1].name))
    def available():
        return (not (stopped and stopped.is_set()) and not (stop_when and stop_when())
                and (deadline is None or time.monotonic() < deadline - 1))
    def one(sha, art):
        if digest(art) != sha:
            raise ConfigError("JVM replay input changed: " + art.name)
        item = {"input": str(art.relative_to(root)), "input_sha256": sha, "stable_replay": False,
            "replays": [], "fault": None, "status": "pending_replay", "reportable": False,
            "blockers": ["independent production reproduction", "security impact", "upstream status"]}
        faults, resources, unknowns, paths = [], [], [], set()
        previous = saved.get(sha, {}).get("replays", []) if not retry_all else []
        if isinstance(previous, list):
            for row in previous[:attempts]:
                seen = observation(row, campaign, recipe["target_class"], format)
                if seen is None or row["path"] in paths:
                    break
                paths.add(row["path"])
                item["replays"].append({**row, **({"unclassified_exception": seen[2]} if seen[2] else {})})
                faults.append(seen[0])
                resources.append(seen[1])
                if seen[2]:
                    unknowns.append(seen[2])
        for index in range(len(faults), attempts):
            if not available():
                break
            name = unused_log(campaign, sha, index)
            try:
                result = execute(["--keep_going=1", "-runs=1", "/campaign/crashes/" + art.name], name,
                                 remaining_timeout(timeout_s, deadline, stopped))
            except BudgetExpired:
                break
            output = (result.stdout + result.stderr).decode(errors="replace")
            finding = fault(output, recipe["target_class"], format=format)
            row = {"path": name, "sha256": digest(campaign / name), "exit_code": result.returncode}
            incomplete = failure_reason(output, result.returncode) if not finding else ""
            unknown = unclassified_exception(output, result.returncode) if not finding else None
            if unknown:
                row["unclassified_exception"] = unknown
                unknowns.append(unknown)
            if incomplete:
                row["incomplete_reason"] = incomplete
            item["replays"].append(row)
            faults.append(finding)
            resources.append(resource_verdict(output) if result.returncode and not finding else "")
            if incomplete:
                break
        item["fault"] = faults[0] if faults else None
        if unknowns:
            item["unclassified_exceptions"] = unknowns
        if digest(art) != sha:
            raise ConfigError("JVM replay input changed during execution: " + art.name)
        if len(faults) == attempts and not any(row.get("incomplete_reason") for row in item["replays"]):
            item["stable_replay"] = bool(faults[0]) and all(f and f["signature"] == faults[0]["signature"] for f in faults)
            resource = resources[0] if resources[0] and all(r == resources[0] for r in resources) else ""
            if resource:
                item["resource_verdict"] = resource
            item["status"] = ("needs_review" if item["stable_replay"] else "resource_limit" if resource else
                              "unclassified_fault" if unknowns else "not_reproduced")
        return item
    def register(item, *, retained=False):
        if not item["stable_replay"]:
            return
        finding = item["fault"]
        property_context = {}
        if finding.get("property_id"):
            from fbv3.jvm.properties import binding
            runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
            property_context["semantic_property"] = binding(recipe, finding, runtime["files"])
        matched = [w for w in witnesses.get(item["input_sha256"], []) if w["fault"]["signature"] == finding["signature"]]
        crash_id, _ = store.add_crash("jvm", finding["signature"], finding["signature_short"],
            crash_class=finding["class"], source="jazzer", artifact=str(root / item["input"]),
            top_frames=finding["frames"], vh_id=matched[0]["vh_id"] if matched else "",
            source_frames=finding["source_frames"],
            **({"jvm_recursion_cycle": finding["recursion_cycle"]} if finding.get("recursion_cycle") else {}),
            **({"jvm_fault_format": finding["fault_format"]} if finding.get("fault_format") else {}), **property_context,
            output_tail=(campaign / item["replays"][0]["path"]).read_text(errors="replace"))
        for witness in matched:
            if retained and store.get_vh(witness["vh_id"])["status"] in ("rejected", "poc_generated"):
                continue
            store.update_vh(witness["vh_id"], crash_id=crash_id, poc_status="crashed")
            store.move_vh(witness["vh_id"], "poc_generated", reason="independent JVM replay matched the probe signature")
    if not retry_all:
        # A continuation has a fresh store. Re-decode intact evidence before
        # registering its historical replay; downstream review still runs.
        for sha, art in inputs.items():
            item = saved.get(sha, {})
            if complete(item, campaign, attempts, recipe["target_class"], format):
                item["input"] = str(art.relative_to(root))
                register(item, retained=True)
    attempted = replayed = 0
    source, jobs = iter(pending), deque()
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="jvm-replay") as pool:
        def submit():
            if available() and (item := next(source, None)) is not None:
                jobs.append(pool.submit(one, *item))
        for _ in range(workers):
            submit()
        while jobs:
            item = jobs.popleft().result()
            attempted += bool(item["replays"])
            replayed += complete(item, campaign, attempts, recipe["target_class"], format)
            register(item)
            saved[item["input_sha256"]] = item
            save(campaign / "findings.json", list(saved.values()))
            if on_progress:
                on_progress(attempted, replayed, len(pending))
            submit()
    save(campaign / "findings.json", list(saved.values()))
    return {"records": list(saved.values()), "attempted": attempted, "replayed": replayed,
            "pending": sum(not complete(saved.get(sha, {}), campaign, attempts, recipe["target_class"], format) for sha in inputs)}
