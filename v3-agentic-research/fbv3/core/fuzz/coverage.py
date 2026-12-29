"""Function index and coverage from the coverage-instrumented build.

The coverage build is run over a corpus and ``llvm-cov export`` turns the
profile into per-function rows (name, file, line range, execution count). One
export gives both halves of the directed queue with no static analysis:

* A: functions with ``execution_count > 0`` -- proven reachable from the harness;
* B: project functions linked into the target but not yet executed.

Runs in the workspace container (anything with an ``exec(argv, timeout=)``
returning a CompletedProcess with bytes output).
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import shlex
import time
import uuid
from dataclasses import asdict, dataclass
from importlib import resources
from pathlib import Path, PurePosixPath

from fbv3.common.files import atomic_text

logger = logging.getLogger(__name__)

NON_PROJECT = ("/usr/", "/fbv3/", "/src/llvm-project/", "compiler-rt/", "/root/.cache/", "libfuzzer/",
               "/src/aflplusplus/", "/src/libfuzzer/", "/src/honggfuzz/")


@dataclass
class FunctionRow:
    name: str
    file: str
    start_line: int
    end_line: int
    execution_count: int
    regions_total: int = 0
    regions_covered: int = 0
    branches_total: int = 0
    branches_covered: int = 0
    uncovered_starts: tuple[int, ...] = ()  # where uncovered regions and branch sides start
    uncovered_branches: tuple[tuple[int, int, int, int, int], ...] = ()  # start/end coordinates, side 0=true/1=false
    lines_total: int = 0
    lines_covered: int = 0
    expanded_regions_total: int = 0
    expanded_regions_covered: int = 0
    expanded_branches_total: int = 0
    expanded_branches_covered: int = 0
    # file, start/end coordinates, side, compiled symbol, file ID, expanded file ID
    uncovered_expanded_branches: tuple[tuple, ...] = ()
    written_name: str = ""  # its name in the source, when the build renamed it

    @property
    def aliases(self) -> set[str]:
        return function_aliases(self.name) | ({self.written_name} if self.written_name else set())

    # Kept only on live LLVM rows. Index files and agent prompts stay compact.
    covered_branch_locations = ()

    def to_dict(self) -> dict:
        return asdict(self)


def measurement_key(coverage_binary: str, corpus_dir: str) -> str:
    return hashlib.sha256((coverage_binary + "\0" + corpus_dir).encode()).hexdigest()[:16]


WATCHED_RUNS = 20  # replays whose loaded libraries are noted


def loaded_libraries(scratch: str) -> str:
    """Shell functions for a target that keeps the project's code in shared libraries, linked or
    opened at run time: each has its own coverage map, which llvm-cov reads only when it is named.
    ``watched`` runs a command and notes what it loads below ``scratch``, for the
    first runs only: a corpus has thousands, and scratch space is small; ``find_objects`` then puts
    the llvm-cov arguments for the instrumented ones into ``objects``."""
    return rf"""
watched_runs=0
watched() {{
  watched_runs=$((watched_runs+1))
  if [ $watched_runs -gt {WATCHED_RUNS} ]; then "$@"; else LD_DEBUG=files LD_DEBUG_OUTPUT="{scratch}/loaded" "$@"; fi
}}
find_objects() {{
  objects=()
  while IFS= read -r library; do
    if [ -f "$library" ] && grep -q __llvm_covmap "$library"; then objects+=(-object "$library"); fi
  done < <(find "{scratch}" -maxdepth 1 -name 'loaded.*' -exec sed -n 's/.*calling init: \(\/.*\)$/\1/p' {{}} + | sort -u)
}}
"""


def export_script(coverage_binary: str, corpus_dir: str, prof_dir: str, max_inputs: int = 4000,
                  replay_seconds: int = 300, *, cumulative: bool = False,
                  scratch_root: str | None = None, full_replay: bool = False) -> str:
    # Preparing thousands of links on a mounted filesystem can consume the
    # entire replay window. Bound that preparation too; the persistent fair
    # selector and cumulative LLVM profile continue the work on later exports.
    replay_seconds = max(1, int(replay_seconds))
    # Independent comparisons must measure the complete saved set. The outer
    # timeout still bounds enumeration and execution, even on huge corpora.
    max_inputs = 100_000 if full_replay else min(max(1, int(max_inputs)), 16 * replay_seconds)
    selector = resources.files("fbv3.core.fuzz").joinpath("corpus_selection.py").read_text(encoding="utf-8")
    metadata = resources.files("fbv3.core.fuzz").joinpath("replay_metadata.py").read_text(encoding="utf-8")
    key = measurement_key(coverage_binary, corpus_dir)
    selection_state = str(PurePosixPath(prof_dir).parent / ("selection-" + key + ".json"))
    cache_base = str(PurePosixPath(prof_dir).parent / ("profile-" + key))
    return f"""
set -e
binary={shlex.quote(coverage_binary)}
corpus={shlex.quote(corpus_dir)}
prof={shlex.quote(prof_dir)}
scratch_root={shlex.quote(scratch_root or '')}
selection_state={shlex.quote(selection_state)}
cache_base={shlex.quote(cache_base)}
cumulative={str(bool(cumulative)).lower()}
if [ -n "$scratch_root" ]; then
  mkdir -p "$scratch_root"
  prof=$(mktemp -d "$scratch_root/fbv3-coverage.XXXXXXXX")
else
  rm -rf "$prof" && mkdir -p "$prof"
fi
cache_stage=""
trap 'rm -rf "$prof"; if [ -n "$cache_stage" ]; then rm -rf "$cache_stage"; fi' EXIT
: > "$prof/empty_input"
{loaded_libraries("$prof")}
deadline=$((SECONDS + {max(1, int(replay_seconds))}))
binary_sha=""
cache_reused=false
cache_saved=false
if [ "$cumulative" = true ]; then
  binary_sha=$(sha256sum <"$binary")
  binary_sha=${{binary_sha%% *}}
  [[ "$binary_sha" =~ ^[0-9a-f]{{64}}$ ]]
  cache="$cache_base-$binary_sha.profdata"
fi
# LLVM's online merge pool keeps one profile per instrumented module instead
# of retaining a full profile for every corpus input. Its runtime locks also
# make this safe when an instrumented target creates child processes.
export LLVM_PROFILE_FILE="$prof/replay-%m.profraw"
# Share a fair selection between the batch and individual replay paths. The
# state records scheduling only; LLVM remains the source of coverage evidence.
cat >"$prof/corpus_selection.py" <<'FBV3_CORPUS_SELECTION'
{selector}
FBV3_CORPUS_SELECTION
cat >"$prof/replay_metadata.py" <<'FBV3_REPLAY_METADATA'
{metadata}
FBV3_REPLAY_METADATA
selection_started=$SECONDS
python3 "$prof/corpus_selection.py" select "$corpus" "$prof/batch-corpus" "$selection_state" {max(1, int(max_inputs))} "$binary_sha" >"$prof/selection.json"
selection_seconds=$((SECONDS - selection_started))
max_len=$(python3 -c 'import json,sys; print(max(1,json.load(open(sys.argv[1]))["max_size"]))' "$prof/selection.json")
# A libFuzzer coverage binary can replay its initial corpus in one process.
# This avoids thousands of startup/loader costs on a resumed hunt.
batch_ok=false
batch_status=no_driver
batch_exit=-1
batch_elapsed=0
: > "$prof/replayed.list"
batch_seconds=$((deadline - SECONDS))
# A real 4000-input yyjson corpus needs more than ten seconds to initialise.
# Cap this phase at one third of the replay allowance and thirty seconds;
# let a healthy batch finish before launching individual fallback processes.
[ "$batch_seconds" -le {min(30, max(1, replay_seconds // 3))} ] || batch_seconds={min(30, max(1, replay_seconds // 3))}
if [ "$batch_seconds" -le 0 ]; then batch_status=budget_exhausted; fi
if [ "$batch_seconds" -gt 0 ] && nm -g "$binary" 2>"$prof/detect.err" | grep -q ' LLVMFuzzerRunDriver$'; then
  batch_started=$SECONDS
  if watched timeout -k 1 "$batch_seconds" "$binary" -runs=0 -timeout=2 -max_len="$max_len" "$prof/batch-corpus" >"$prof/replay.log" 2>&1; then
    batch_ok=true
    batch_exit=0
    batch_status=completed
  else
    batch_exit=$?
    batch_status=failed
    if [ "$batch_exit" -eq 124 ] || [ "$batch_exit" -eq 137 ]; then batch_status=timeout; fi
  fi
  batch_elapsed=$((SECONDS - batch_started))
fi
i=0
individual_clean=0
individual_timeouts=0
individual_nonzero=0
if [ "$batch_ok" = false ]; then
  for f in "$prof/batch-corpus"/*; do
    [ -f "$f" ] || continue
    remaining=$((deadline - SECONDS))
    [ "$remaining" -gt 0 ] || break
    [ "$remaining" -le 2 ] || remaining=2
    if watched timeout -k 1 "$remaining" "$binary" "$f" >/dev/null 2>&1; then
      individual_clean=$((individual_clean+1))
    else
      individual_exit=$?
      if [ "$individual_exit" -eq 124 ] || [ "$individual_exit" -eq 137 ]; then
        individual_timeouts=$((individual_timeouts+1))
      else
        individual_nonzero=$((individual_nonzero+1))
      fi
    fi
    printf '%s\\n' "${{f##*/}}" >> "$prof/replayed.list"
    i=$((i+1))
    [ $i -ge {max(1, int(max_inputs))} ] && break
  done
fi
watched timeout -k 1 1 "$binary" "$prof/empty_input" >/dev/null 2>&1 || true
llvm-profdata merge -num-threads=1 -sparse "$prof"/*.profraw -o "$prof/fresh.profdata"
if [ "$cumulative" = true ] && [ -f "$cache" ] && [ ! -L "$cache" ]; then
  if llvm-profdata merge -num-threads=1 -sparse "$cache" "$prof/fresh.profdata" -o "$prof/merged.profdata" 2>"$prof/cache.err"; then
    cache_reused=true
  else
    echo "previous coverage profile could not be merged; using this replay:" >&2
    cat "$prof/cache.err" >&2
  fi
fi
if [ "$cache_reused" = false ]; then
  mv "$prof/fresh.profdata" "$prof/merged.profdata"
fi
find_objects
# LLVM's host CPU autodetection can exceed a container's CPU and memory limits.
llvm-cov export -num-threads=1 -instr-profile="$prof/merged.profdata" -skip-expansions -Xdemangler=c++filt \\
  "$binary" "${{objects[@]}}" 2>"$prof/export.err" \\
  || {{ echo "demangling export failed:" >&2; cat "$prof/export.err" >&2; \\
       llvm-cov export -num-threads=1 -instr-profile="$prof/merged.profdata" -skip-expansions "$binary" "${{objects[@]}}"; }}
if [ "$cumulative" = true ]; then
  after_sha=$(sha256sum <"$binary")
  after_sha=${{after_sha%% *}}
  if [ "$after_sha" != "$binary_sha" ]; then
    echo "coverage binary changed during measurement" >&2
    exit 1
  fi
  previous_sha=""
  if [ -f "$cache_base.current" ] && [ ! -L "$cache_base.current" ]; then
    read -r previous_sha <"$cache_base.current" || true
  fi
  # Scratch may be on another filesystem. Copy beside the retained cache
  # first so interruption or ENOSPC cannot publish a partial profile.
  if cache_stage=$(mktemp -d "$cache_base-stage.XXXXXXXX") && \\
      cp "$prof/merged.profdata" "$cache_stage/profile" && \\
      mv -T "$cache_stage/profile" "$cache"; then
    cache_saved=true
    if printf '%s\\n' "$binary_sha" >"$cache_stage/current" && mv -T "$cache_stage/current" "$cache_base.current"; then
      if [[ "$previous_sha" =~ ^[0-9a-f]{{64}}$ ]] && [ "$previous_sha" != "$binary_sha" ]; then
        rm -f "$cache_base-$previous_sha.profdata" || true
      fi
    fi
  else
    echo "could not retain cumulative coverage; current measurement remains valid" >&2
  fi
  if [ -n "$cache_stage" ]; then rm -rf "$cache_stage"; cache_stage=""; fi
fi
# A failed LLVM merge/export is not a completed measurement. Leave its
# reservation pending so the next export retries those inputs.
python3 "$prof/corpus_selection.py" finish "$selection_state" "$prof/selection.json" "$prof/replayed.list" "$batch_ok" \\
  || echo "could not acknowledge the coverage replay; unacknowledged inputs will be retried" >&2
python3 "$prof/replay_metadata.py" "$prof/selection.json" "$prof/replay.log" \\
  --selection-seconds "$selection_seconds" --batch-status "$batch_status" --batch-exit-code "$batch_exit" \\
  --batch-seconds "$batch_elapsed" --individual-counts "$individual_clean" "$individual_timeouts" "$individual_nonzero" \\
  --cumulative "$cumulative" --cache-reused "$cache_reused" --cache-saved "$cache_saved" \\
  --binary-sha256 "$binary_sha" >&2
"""

DEMANGLE = "c++filt 2>/dev/null || llvm-cxxfilt 2>/dev/null || cat"


# llvm-cov region: [line_start, col_start, line_end, col_end, count, file_id,
# expanded_file_id, kind], kind 0 = Code, 1 = Expansion, 2 = Skipped, 3 = Gap.
REGION_KIND, REGION_FILE_ID = 7, 5


def _code_regions(regions: list) -> list:
    """Only the function's own code regions bound its body.

    A macro expanded inside a function contributes a region at the macro's
    own line, so zlib's deflate() came out spanning lines 58-1290 -- nearly
    the whole file -- instead of 981-1290. A finder then reads 1200 lines
    instead of the function, and the coverage frontier reports every name in
    the file as something that function calls.
    """
    code = [r for r in regions
            if len(r) > REGION_KIND and r[REGION_KIND] == 0 and r[REGION_FILE_ID] == 0]
    return code or regions


def _plain_name(name: str, file: str) -> str:
    """``trees.c:pqdownheap`` -> ``pqdownheap``.

    llvm-cov qualifies internal linkage by the translation unit, which may
    differ from the defining header. Keep the source symbol and let the file
    and line range identify its body.
    """
    filename = file.replace("\\", "/").rsplit("/", 1)[-1]
    prefix = filename + ":"
    if filename and name.startswith(prefix) and not name.startswith(prefix + ":"):
        return name[len(prefix):]
    match = re.match(r"^.+\.(?:c|cc|cpp|cxx|c\+\+|h|hh|hpp|hxx|m|mm):(?!:)(.+)$", name, re.IGNORECASE)
    return match.group(1) if match else name


def function_source_name(name: str) -> str:
    """Qualified source spelling of a demangled function or overload family."""
    name = _plain_name(name, "")
    operators = {}
    def protect(match):
        token = f"__fbv3_operator_{len(operators)}__"
        operators[token] = "operator" + match.group(1)
        return token
    protected = re.sub(r"\boperator\s*(<=>|<<=?|>>=?|<=|>=|<|>|\(\))", protect,
                       name.replace("(anonymous namespace)", "__anonymous_namespace__"))
    depth, stem = 0, []
    for char in protected:
        if char == "<":
            depth += 1
        elif char == ">" and depth:
            depth -= 1
        elif char == "(" and depth == 0:
            break
        if depth == 0 and char != ">":
            stem.append(char)
    short = "".join(stem).strip().rsplit(" ", 1)[-1]
    short = short.replace("__anonymous_namespace__", "(anonymous namespace)")
    for token, operator in operators.items():
        short = short.replace(token, operator)
    return short


def function_aliases(name: str) -> set[str]:
    """Source spellings without changing each overload's indexed identity."""
    short = function_source_name(name)
    aliases = {name, short, short.rsplit("::", 1)[-1]}
    return {alias for alias in aliases if alias and not alias.startswith("_Z")}


HARNESS_ENTRIES = frozenset({"LLVMFuzzerTestOneInput", "LLVMFuzzerInitialize", "LLVMFuzzerCustomMutator",
                            "LLVMFuzzerCustomCrossOver", "LLVMFuzzerRunDriver"})


def _coverage_path(value: str) -> str:
    value = str(value).replace("\\", "/").removeprefix("./")
    return re.sub(r"^(?:[A-Za-z]:)?/src/", "", value)


def is_harness_function(name: str, file: str = "", harness_files=()) -> bool:
    """Recognize entry symbols and resolved source files without basename guesses."""
    if function_aliases(name) & HARNESS_ENTRIES:
        return True
    normalized = _coverage_path(file)
    return bool(normalized and any(normalized == _coverage_path(path) for path in harness_files))


def harness_file_resolution(rows, harness_files=()) -> tuple[set[str], set[str]]:
    """Separate identified driver files from paths that still have ambiguous provenance."""
    files = {_coverage_path(row.file) for row in rows if row.file}
    entry_files = {_coverage_path(row.file) for row in rows
                   if row.file and function_aliases(row.name) & HARNESS_ENTRIES}
    resolved, ambiguous = set(), set()
    for path in sorted(harness_files, key=lambda path: "/" not in _coverage_path(path)):
        reference = _coverage_path(path)
        if not reference:
            continue
        basename = reference.rsplit("/", 1)[-1]
        strong = {name for name in files if name == reference or
                  ("/" in reference and not reference.startswith("/") and
                   not re.match(r"^[A-Za-z]:/", reference) and name.endswith("/" + reference))}
        # A bare filename does not distinguish /src/fuzz/x.c from /src/lib/x.c.
        candidates = strong if "/" in reference else {
            name for name in files if name.rsplit("/", 1)[-1] == basename}
        if len(candidates) > 1:
            identified = candidates & resolved
            identified = identified if len(identified) == 1 else candidates & entry_files
            if len(identified) == 1:
                candidates = identified
        if len(candidates) == 1:
            resolved.update(candidates)
        elif len(candidates) > 1:
            ambiguous.update(candidates)
    return resolved, ambiguous - resolved


def resolve_harness_files(rows, harness_files=()) -> set[str]:
    return harness_file_resolution(rows, harness_files)[0]


def project_functions(rows, harness_files=(), *, exclude_ambiguous=False) -> list[FunctionRow]:
    rows = list(rows)
    resolved, ambiguous = harness_file_resolution(rows, harness_files)
    if exclude_ambiguous:
        resolved |= ambiguous
    return [row for row in rows if not is_harness_function(row.name, row.file, resolved)]


def _line_hits(regions: list) -> dict[int, bool]:
    """Executed or not, per line: inner regions decide, and a line two regions share counts if either ran."""
    hits: dict[int, bool] = {}
    for region in sorted(regions, key=lambda r: (r[0], r[1], -r[2], -r[3])):
        first, last, ran = region[0], region[2], region[4] > 0
        for line in range(first, last + 1):
            hits[line] = ran or (line in (first, last) and hits.get(line, False))
    return hits


def parse_export(data: dict) -> list[FunctionRow]:
    rows: list[FunctionRow] = []
    region_hits: dict[tuple, dict[tuple, bool]] = {}
    branch_hits: dict[tuple, dict[tuple, bool]] = {}
    line_hits: dict[tuple, dict[int, bool]] = {}
    expanded_hits: dict[tuple, tuple[dict, dict]] = {}
    active_expansions: dict[tuple, set] = {}
    for export in data.get("data", []):
        for fn in export.get("functions", []):
            filenames = fn.get("filenames") or []
            if not filenames or any(m in filenames[0] for m in NON_PROJECT):
                continue
            regions = _code_regions(fn.get("regions") or [])
            start = min((r[0] for r in regions), default=0)
            end = max((r[2] for r in regions), default=start)
            row = FunctionRow(_plain_name(fn.get("name", ""), filenames[0]), filenames[0],
                              int(start), int(end), int(fn.get("count", 0)))
            rows.append(row)
            key = row.name, row.file
            measured = line_hits.setdefault(key, {})
            for line, hit in _line_hits(regions).items():
                measured[line] = measured.get(line, False) or hit
            measured = region_hits.setdefault(key, {})
            for region in fn.get("regions") or []:
                if len(region) > REGION_KIND and region[REGION_KIND] == 0 and region[REGION_FILE_ID] == 0:
                    coordinate = tuple(region[:4])
                    measured[coordinate] = measured.get(coordinate, False) or region[4] > 0
            measured = branch_hits.setdefault(key, {})
            # LLVM branches carry true/false counts at 4/5 and file ID at 6.
            # Keep the function's own file: expanded macros have other locations.
            for branch in fn.get("branches") or []:
                if len(branch) >= 9 and branch[6] == 0:
                    for direction in (4, 5):
                        coordinate = (*branch[:4], direction)
                        measured[coordinate] = measured.get(coordinate, False) or branch[direction] > 0
            # Keep expansion locations separate from the function body. A macro
            # can live in another file and occur repeatedly in one function.
            expanded_regions, expanded_branches = expanded_hits.setdefault(key, ({}, {}))
            active = active_expansions.setdefault(key, set())
            for kind, entries, file_at, expanded_at, measured in (
                    ("region", fn.get("regions") or [], 5, 6, expanded_regions),
                    ("branch", fn.get("branches") or [], 6, 7, expanded_branches)):
                for entry in entries:
                    if len(entry) < (8 if kind == "region" else 9):
                        continue
                    file_id, expanded_id = int(entry[file_at]), int(entry[expanded_at])
                    if (not (file_id or expanded_id) or not 0 <= file_id < len(filenames)
                            or any(part in filenames[file_id] for part in NON_PROJECT)):
                        continue
                    location = (filenames[file_id], *map(int, entry[:4]))
                    identity = (str(fn.get("name", "")), file_id, expanded_id)
                    if kind == "region":
                        if entry[7] == 0:
                            coordinate = (*location, *identity)
                            measured[coordinate] = measured.get(coordinate, False) or entry[4] > 0
                    else:
                        if entry[4] > 0 or entry[5] > 0:
                            active.add((*location, *identity))
                        for direction in (4, 5):
                            coordinate = (*location, direction - 4, *identity)
                            measured[coordinate] = measured.get(coordinate, False) or entry[direction] > 0
    merged: dict[tuple, FunctionRow] = {}
    for row in rows:  # one row per instantiation: keep the max count, widest span
        cur = merged.get((row.name, row.file))
        if cur is None:
            merged[(row.name, row.file)] = row
        else:
            cur.execution_count = max(cur.execution_count, row.execution_count)
            cur.start_line = min(cur.start_line, row.start_line) or cur.start_line
            cur.end_line = max(cur.end_line, row.end_line)
    for key, row in merged.items():
        regions, branches, lines = region_hits[key], branch_hits[key], line_hits[key]
        row.lines_total, row.lines_covered = len(lines), sum(lines.values())
        row.regions_total, row.regions_covered = len(regions), sum(regions.values())
        row.branches_total, row.branches_covered = len(branches), sum(branches.values())
        row.covered_branch_locations = tuple((*loc[:4], loc[4] - 4) for loc, hit in branches.items() if hit)
        row.uncovered_starts = tuple(sorted({location[0] for samples in (regions, branches)
                                            for location, hit in samples.items() if not hit}))[:32]
        row.uncovered_branches = tuple(sorted((*location[:4], location[4] - 4)
                                               for location, hit in branches.items() if not hit))[:32]
        expanded_regions, expanded_branches = expanded_hits[key]
        row.expanded_regions_total, row.expanded_regions_covered = len(expanded_regions), sum(expanded_regions.values())
        row.expanded_branches_total, row.expanded_branches_covered = len(expanded_branches), sum(expanded_branches.values())
        row.uncovered_expanded_branches = tuple(sorted(
            (location for location, hit in expanded_branches.items() if not hit),
            key=lambda location: ((*location[:5], *location[6:]) not in active_expansions[key], location)))[:32]
    return list(merged.values())


def collect_functions(ws, *, coverage_binary: str, corpus_dir: str, timeout_s: int = 900) -> tuple[list[FunctionRow], str]:
    """(rows, error), with one LLVM export per shared workspace at a time."""
    from fbv3.common.config import ConfigError
    from fbv3.common.locks import file_lock
    timeout_s = max(1, int(timeout_s))
    root = getattr(ws, "root", None)
    if root is None:
        # A throwaway probe has its own container and profile directory.
        return _collect_functions(ws, coverage_binary=coverage_binary, corpus_dir=corpus_dir, timeout_s=timeout_s)
    deadline = time.monotonic() + timeout_s
    try:
        with file_lock(Path(root) / "coverage/.fbv3-export.lock", "coverage measurement", wait_s=timeout_s):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return [], "coverage measurement budget exhausted while waiting for another export"
            return _collect_functions(ws, coverage_binary=coverage_binary, corpus_dir=corpus_dir,
                                      timeout_s=max(1, math.ceil(remaining)))
    except (ConfigError, OSError) as exc:
        return [], "coverage measurement lock failed: " + str(exc)


def isolated_replay(ws, *, coverage_binary: str, corpus_dir: str, timeout_s: int):
    """Replay without importing history or replacing the live exploration measurement."""
    metadata = {}
    rows, error = _collect_functions(ws, coverage_binary=coverage_binary, corpus_dir=corpus_dir,
                                     timeout_s=timeout_s, isolated=metadata)
    return rows, metadata, error


def _collect_functions(ws, *, coverage_binary: str, corpus_dir: str, timeout_s: int,
                       isolated: dict | None = None) -> tuple[list[FunctionRow], str]:
    """Run one bounded export while the workspace lock is held."""
    prof_dir = f"/ws/coverage/prof-{uuid.uuid4().hex[:12]}"
    timeout_s = max(1, int(timeout_s))
    started = time.monotonic()
    script = export_script(coverage_binary, corpus_dir, prof_dir,
                           replay_seconds=max(1, int(timeout_s * 0.7)), cumulative=isolated is None,
                           scratch_root="/tmp", full_replay=isolated is not None)
    res = ws.exec(["timeout", "-k", "5", str(timeout_s), "bash", "-lc", script], timeout=timeout_s + 10)
    if res.returncode != 0:
        resource_hint = ("INFRA: the coverage process received SIGKILL. Check the container's memory limit and logs; "
                         "increase the toolbox/job memory allocation and resume if it was OOM-killed. "
                         "Keep the target instrumented. This is not evidence of a target defect. "
                         if res.returncode in (137, -9) else "")
        return [], f"coverage export failed (exit {res.returncode}): {resource_hint}{res.stderr.decode('utf-8', 'replace')[-1500:]}"
    try:
        data = json.loads(res.stdout.decode("utf-8", "replace"))
    except ValueError as exc:
        return [], f"llvm-cov export did not produce JSON: {exc}"
    rows = parse_export(data)
    for line in res.stderr.decode("utf-8", "replace").splitlines():
        if not line.startswith("FBV3_COVERAGE_REPLAY="):
            continue
        try:
            replay = json.loads(line.partition("=")[2])
            if not isinstance(replay, dict) or type(replay.get("replay_complete")) is not bool or any(
                    type(replay.get(key)) is not int or replay[key] < 0 for key in ("available", "selected", "max_size", "generation")):
                continue
            measured = {**replay, "measured_at": time.time(), "binary": coverage_binary, "corpus": corpus_dir}
            if isolated is not None:
                isolated.update(measured)
            elif getattr(ws, "root", None) is not None:
                atomic_text(Path(ws.root) / "coverage/measurement.json", json.dumps(measured) + "\n")
            if replay["selected"] < replay["available"] or not replay.get("replay_complete"):
                detail = (f"; replayed {replay['replayed']}" if type(replay.get("replayed")) is int else "")
                logger.info("coverage replay selected %d/%d corpus inputs%s%s", replay["selected"], replay["available"], detail,
                            "; replay time limit reached" if not replay.get("replay_complete") else "")
            batch = replay.get("batch_replay") or {}
            if batch.get("status") in ("failed", "timeout"):
                logger.info("coverage batch replay %s (exit %s, %ss); %d individual attempt(s)",
                            batch["status"], batch.get("exit_code"), batch.get("elapsed_seconds"),
                            (replay.get("individual_replay") or {}).get("attempted", 0))
        except (ValueError, TypeError, OSError):
            continue
        break
    remaining = int(timeout_s - (time.monotonic() - started))
    if remaining > 0:
        rows = demangle(ws, rows, timeout_s=min(120, remaining))
    if getattr(ws, "root", None) is not None:
        from fbv3.core.fuzz.written_names import add_written_names
        add_written_names(rows, Path(ws.root) / "src")
    return rows, ""


def demangle(ws, rows: list[FunctionRow], timeout_s: int = 120) -> list[FunctionRow]:
    """Turn any mangled C++ names into the ones that appear in the source.

    llvm-cov only demangles when its -Xdemangler run succeeds; when that falls
    back, every C++ name comes out as _ZNK6json11... The agents read the source
    and the mapper submits what they see there, so a mangled index disagrees
    with them -- json11's came out 141 names of 142 mangled.
    """
    mangled = sorted({r.name for r in rows if r.name.startswith("_Z")})
    if not mangled:
        return rows
    res = ws.exec(["timeout", "-k", "5", str(max(1, timeout_s)), "bash", "-lc", DEMANGLE], timeout=timeout_s + 10,
                  stdin=("\n".join(mangled) + "\n").encode())
    out = res.stdout.decode("utf-8", "replace").splitlines()
    if len(out) != len(mangled):
        logger.warning("demangling returned %d names for %d symbols; keeping the mangled ones",
                       len(out), len(mangled))
        return rows
    table = {m: d.strip() for m, d in zip(mangled, out) if d.strip() and d.strip() != m}
    for r in rows:
        if r.name in table:
            r.name = table[r.name]
    return rows


def write_index(rows: list[FunctionRow], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_text(path, json.dumps([r.to_dict() for r in rows], indent=1) + "\n")


def exploration_order(row: FunctionRow) -> tuple:
    """Reachable functions with unexplored decisions precede hot simple helpers."""
    return (-(row.branches_total - row.branches_covered + row.expanded_branches_total - row.expanded_branches_covered),
            -(row.regions_total - row.regions_covered + row.expanded_regions_total - row.expanded_regions_covered), -row.execution_count,
            row.file, row.start_line, row.name)


def has_uncovered(row: FunctionRow) -> bool:
    return (row.branches_covered < row.branches_total or row.regions_covered < row.regions_total
            or row.expanded_branches_covered < row.expanded_branches_total
            or row.expanded_regions_covered < row.expanded_regions_total)


def exploration_evidence(row: FunctionRow, *, max_branches: int = 8) -> dict:
    selected = row.uncovered_branches[:max(0,min(32,max_branches))]
    expanded = row.uncovered_expanded_branches[:max(0,min(32,max_branches))]
    return {"execution_count": row.execution_count, "regions_covered": row.regions_covered,
            "regions_total": row.regions_total, "branches_covered": row.branches_covered,
            "branches_total": row.branches_total, "uncovered_starts": list(row.uncovered_starts),
            "uncovered_starts_kind":"uncovered_region_or_branch_start",
            "uncovered_branches":[{"start":list(branch[:2]), "end":list(branch[2:4]),
                "side":"true" if branch[4] == 0 else "false"} for branch in selected],
            "uncovered_branches_complete":row.branches_total-row.branches_covered <= len(selected),
            "expanded_coverage":{"regions_total":row.expanded_regions_total, "regions_covered":row.expanded_regions_covered,
                "branches_total":row.expanded_branches_total, "branches_covered":row.expanded_branches_covered,
                "uncovered_branches":[{"file":branch[0], "start":list(branch[1:3]), "end":list(branch[3:5]),
                    "side":"true" if branch[5] == 0 else "false", "function":branch[6],
                    "file_id":branch[7], "expanded_file_id":branch[8]} for branch in expanded],
                "uncovered_branches_complete":row.expanded_branches_total-row.expanded_branches_covered <= len(expanded)}}


def exploration_state(rows: list[FunctionRow]) -> tuple:
    """Ignore increasing execution counts when deciding whether new code opened."""
    return tuple(sorted((row.name, row.file, bool(row.execution_count), row.regions_covered,
                         row.branches_covered, tuple(row.uncovered_starts),
                         row.expanded_regions_covered,
                         row.expanded_branches_covered) for row in rows))


def exploration_gained(before: tuple, after: tuple) -> bool:
    """A smaller corpus or a higher execution count is not new code coverage."""
    previous = {(name, file): (reached, regions, branches, set(lines), expanded_regions, expanded_branches)
                for name, file, reached, regions, branches, lines, expanded_regions, expanded_branches in before}
    for name, file, reached, regions, branches, lines, expanded_regions, expanded_branches in after:
        old = previous.get((name, file), (False, 0, 0, set(), 0, 0))
        if (reached and not old[0]) or regions > old[1] or branches > old[2]:
            return True
        if reached and old[0] and old[3].difference(lines):
            return True
        if expanded_regions > old[4] or expanded_branches > old[5]:
            return True
    return False


def exploration_union(before: tuple, after: tuple) -> tuple:
    """Keep the best measured frontier when corpus minimization drops paths."""
    combined = {(name, file): (reached, regions, branches, set(lines), expanded_regions, expanded_branches)
                for name, file, reached, regions, branches, lines, expanded_regions, expanded_branches in before}
    for name, file, reached, regions, branches, lines, expanded_regions, expanded_branches in after:
        old = combined.get((name, file))
        combined[name, file] = (reached, regions, branches, set(lines), expanded_regions, expanded_branches) if old is None else (
            old[0] or reached, max(old[1], regions), max(old[2], branches), old[3].intersection(lines),
            max(old[4], expanded_regions), max(old[5], expanded_branches))
    return tuple(sorted((name, file, reached, regions, branches, tuple(sorted(lines)), expanded_regions, expanded_branches)
                        for (name, file), (reached, regions, branches, lines, expanded_regions, expanded_branches)
                        in combined.items()))


def load_index(path: Path) -> list[FunctionRow]:
    try:
        return [FunctionRow(**r) for r in json.loads(Path(path).read_text())]
    except (OSError, ValueError, TypeError):
        return []


def snapshot(rows: list[FunctionRow], path: Path) -> dict:
    covered = [r for r in rows if r.execution_count > 0]
    summary = {"functions_total": len(rows), "functions_covered": len(covered),
               "covered_names": sorted(r.name for r in covered),
               "regions_total": sum(r.regions_total for r in rows),
               "regions_covered": sum(r.regions_covered for r in rows),
               "branches_total": sum(r.branches_total for r in rows),
               "branches_covered": sum(r.branches_covered for r in rows),
               "expanded_regions_total": sum(r.expanded_regions_total for r in rows),
               "expanded_regions_covered": sum(r.expanded_regions_covered for r in rows),
               "expanded_branches_total": sum(r.expanded_branches_total for r in rows),
               "expanded_branches_covered": sum(r.expanded_branches_covered for r in rows)}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(summary, indent=1) + "\n")
    return summary
