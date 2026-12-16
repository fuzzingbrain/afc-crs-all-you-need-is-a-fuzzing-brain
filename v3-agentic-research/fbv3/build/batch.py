"""One clean compiler invocation for compatible logic groups, with per-binary evidence."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from fbv3.budget import remaining_timeout
from fbv3.build.builder import BuildResult, choose_binary, classify_infra, excerpt, fuzz_targets, inject_marker, prune_out
from fbv3.build.context_engine import instrument
from fbv3.build.evidence import record, sha256
from fbv3.build.workspace_build import SCRIPT
from fbv3.sandbox import docker


@dataclass
class BatchBuildResult(BuildResult):
    failure_stage: str = ""


@dataclass(frozen=True)
class Submission:
    lg: str
    revision: int
    path: str
    code: str
    binary: str

    def __post_init__(self):
        path = PurePosixPath(self.path)
        if (not self.code.strip() or not path.name or str(path) != self.path or '..' in path.parts
                or (path.is_absolute() and not self.path.startswith('/src/'))
                or path.suffix not in ('.c', '.cc', '.cpp', '.cxx', '.C')
                or any(c in self.path for c in '\0\n:')):
            raise ValueError("Expected harness source and a normalized C/C++ path")
        if self.binary and not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.+-]*', self.binary):
            raise ValueError("Invalid target executable name")

    def identity(self):
        return dict(lg=self.lg, revision=self.revision, path=self.path, binary=self.binary,
                    sha256=hashlib.sha256(self.code.encode()).hexdigest())


def batches(items, limit):
    groups = []
    for item in items:
        for group in groups:
            if len(group) < limit and all(other.path != item.path and
                    (not item.binary or other.binary != item.binary) for other in group):
                group.append(item)
                break
        else:
            groups.append([item])
    return groups


def diagnostics(log, item, *, isolated=False):
    """Only compiler diagnostics anchored to this exact translation unit."""
    path = '/src/' + item.path.removeprefix('/src/')
    paths = [path]
    if isolated:
        relative = path.removeprefix('/src/')
        paths.extend([relative, './' + relative])
    pattern = re.compile('(?:' + '|'.join(map(re.escape, paths)) + ')' + r':\d+(?::\d+)?: (?:fatal )?(error|note):')
    errors, notes = [], []
    active = False
    for line in log.splitlines():
        if match := pattern.match(line):
            if match.group(1) == "error":
                errors.append(line)
                active = True
            elif active:
                notes.append(line)
        elif re.search(r": (?:fatal )?error:", line):
            active = False
        elif isolated and active and re.match(r"[^:]+[.](?:h|hpp|hh|hxx|inc):[0-9]+(?::[0-9]+)?: note:", line):
            # Clang explains argument type mismatches at the declaration in
            # a header. Keep these only for a proven per-LG command block.
            notes.append(line)
    return "\n".join(dict.fromkeys(errors + notes))[:6000]



def _link_results(out, items):
    """Capture each generated link block separately, outside the runtime bundle."""
    results = {}
    for index, item in enumerate(items):
        prefix = f".fbv3-link-{index}"
        status, log = out / (prefix + ".rc"), out / (prefix + ".log")
        if any(p.is_symlink() or not p.is_file() for p in (status, log)):
            continue
        value = status.read_text(errors="replace").strip()
        if not re.fullmatch(r"[0-9]{1,3}", value):
            continue
        status.replace(out.parent / status.name)
        saved = log.replace(out.parent / log.name)
        results[item.lg] = (int(value), saved.read_text(errors="replace"), saved)
    return results


def build_batch(items, *, image, source_dir, recipe, build_dir, sanitizer, engine, language,
                context_guidance, run_id, timeout_s, memory_mb, cpus, allow_network, stopped):
    """Run a single attempt. An absolute overlay selects the existing image recipe."""
    remaining_timeout(timeout_s, stopped=stopped)
    if not items or len(batches(items, len(items))) != 1 or len({i.lg for i in items}) != len(items):
        raise ValueError("Expected one compatible batch with unique LGs")
    workspace = source_dir is not None
    if any(Path(i.path).is_absolute() == workspace for i in items):
        raise ValueError("Mixed source and image overlays")
    out, stage = build_dir / "out", build_dir / "stage"
    out.mkdir(parents=True)
    stage.mkdir()
    markers = {i.lg: 'FBV3MARK-' + uuid.uuid4().hex for i in items}
    manifest = [dict(i.identity(), marker=markers[i.lg]) for i in items]
    (build_dir / 'inputs.json').write_text(json.dumps(manifest, indent=2))
    mounts, copies, staged = [], [], {}
    for n, item in enumerate(items):
        src = stage / f'h{n}{Path(item.path).suffix}'
        code = instrument(item.code, enabled=context_guidance, engine=engine)
        src.write_text(inject_marker(code, markers[item.lg]))
        staged[item.lg] = sha256(src)
        if workspace:
            target = PurePosixPath('/src') / item.path
            copies.append(f'mkdir -p {shlex.quote(str(target.parent))} && cp /fbv3/{src.name} {shlex.quote(str(target))} || exit 1')
        else:
            mounts.extend(docker.bind_mount(src, item.path, 'ro'))
    if workspace:
        (stage / 'build.sh').write_text(recipe)
        mounts.extend(docker.bind_mount(source_dir, '/src_ro', 'ro'))
        mounts.extend(docker.bind_mount(stage, '/fbv3', 'ro'))
        script = SCRIPT.format(harness_copies='\n'.join(copies), uid_gid=docker.uid_gid())
    else:
        script = ('cp "$SRC/build.sh" /out/.fbv3_build_recipe\n'
                  'compile > /out/.fbv3_build.log 2>&1; rc=$?; '
                  f'chown -R {docker.uid_gid()} /out 2>/dev/null; exit $rc')
    argv = ['docker', 'run', '--rm', '--entrypoint', 'bash', *docker.label_args(run_id, 'build', ''),
            *docker.resource_args(memory_mb, cpus, 4096), *docker.build_environment(memory_mb, cpus),
            '-e', f'FUZZING_ENGINE={engine}', '-e', f'SANITIZER={sanitizer}', '-e', 'ARCHITECTURE=x86_64',
            '-e', 'FUZZING_LANGUAGE=' + ('c++' if language == 'c++' else 'c'),
            *([] if allow_network else ['--network', 'none']), *mounts, *docker.bind_mount(out, '/out'),
            image, '-c', docker.BUILD_PREFIX + script]
    proc = docker.run_container(argv, timeout=timeout_s, stopped=stopped)
    log_path = build_dir / 'build.log'
    raw = out / '.fbv3_build.log'
    log = raw.read_text(errors='replace') if raw.is_file() else ''
    log += proc.stderr.decode(errors='replace')
    log_path.write_text(log)
    raw.unlink(missing_ok=True)
    saved = out / '.fbv3_build_recipe'
    if not workspace and saved.is_file():
        recipe = saved.read_text(errors='replace')
        saved.unlink()
    phase = out / ".fbv3-phase"
    in_common = (workspace and phase.is_file() and not phase.is_symlink()
                 and phase.read_bytes() == b"common\n")
    phase.unlink(missing_ok=True)
    links = _link_results(out, items) if workspace else {}
    targets = fuzz_targets(out)
    matches = {i.lg: [] for i in items}
    for name in targets:
        binary = out / name
        if binary.is_symlink():
            continue
        data = binary.read_bytes()
        owners = [lg for lg, marker in markers.items() if marker.encode() in data]
        if len(owners) == 1:
            matches[owners[0]].append(name)
    results = {}
    infra = classify_infra(log, proc.returncode) if proc.returncode else ""
    errors = {i.lg: diagnostics(log, i) for i in items} if proc.returncode and not links else {}
    # A known sibling failure can leave valid earlier executables. An unexplained
    # nonzero exit could mean any build step failed, including runtime packaging.
    explained = len(links) == len(items) and any(rc for rc, _, _ in links.values())
    if explained and proc.returncode == 1:
        # One link's resource failure must not invalidate its successful siblings.
        infra = ""
    unexplained = proc.returncode and not (explained or (not links and any(errors.values())))
    for item in items:
        marked = matches[item.lg]
        result = BatchBuildResult(False, sanitizer, str(out), binaries=marked, log_path=str(log_path))
        results[item.lg] = result
        if infra:
            result.infra = result.error = infra
            continue
        if in_common:
            result.failure_stage = "common"
            result.error = "shared project build stopped before linking"
            result.log_excerpt = excerpt(log)
            continue
        own = errors.get(item.lg)
        if item.lg in links:
            rc, link_log, saved_log = links[item.lg]
            own = diagnostics(link_log, item, isolated=True) if rc else ""
            if rc:
                result.log_path = str(saved_log)
                result.infra = classify_infra(link_log, rc)
                if result.infra or not own:
                    result.failure_stage = "link"
                    result.error = result.infra or f"link step exited {rc}"
                    result.log_excerpt = excerpt(link_log)
                    continue
        if own:
            result.failure_stage = "source"
            result.error, result.log_excerpt = 'source compilation failed', own
            continue
        if unexplained:
            result.error = f'compile exited {proc.returncode}'
            if len(items) == 1:
                result.log_excerpt = excerpt(log)
            continue
        if (item.binary and item.binary not in marked) or not marked:
            result.failure_stage = "mapping"
            result.error = f'No unique marker match for {item.binary or item.path} in this build'
            if len(items) == 1:
                result.log_excerpt = excerpt(log)
            continue
        result.binary, result.error = choose_binary(marked, item.path, item.binary)
        if result.error:
            result.failure_stage = "mapping"
            continue
        record(out, result.binary, log=log, recipe=recipe, image=image, sanitizer=sanitizer,
               engine=engine, language=language, marker=markers[item.lg],
               provided_sources={item.path: item.identity()['sha256']}, staged_sources={item.path: staged[item.lg]})
        result.ok = True
    prune_out(out, {r.binary for r in results.values() if r.ok})
    return results
