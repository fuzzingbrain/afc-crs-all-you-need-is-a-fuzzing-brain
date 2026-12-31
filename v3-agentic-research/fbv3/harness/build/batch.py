"""One clean compiler invocation for compatible harnesses, with per-binary evidence."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from fbv3.common.time_limit import remaining_timeout
from fbv3.harness.build.builder import BuildResult, classify_infra, excerpt, fuzz_targets, inject_marker, prune_out
from fbv3.harness.build.context_engine import instrument
from fbv3.harness.build.evidence import record, sha256
from fbv3.common.config import ConfigError
from fbv3.harness.build.sources import is_part
from fbv3.common.sandbox import docker
from fbv3.common.sandbox.workspace import declared_runtime_files


# The source tree is read-only at /src_ro; each build starts from a clean copy of
# it at /src. ``compile`` is OSS-Fuzz's: it puts the sanitizer and coverage flags
# into $CFLAGS, builds $LIB_FUZZING_ENGINE and then runs /src/build.sh. Java needs
# none of that, because Jazzer instruments classes when it loads them. Builds have
# network, because Maven, Gradle and others fetch dependencies while they compile.
SCRIPT = """
set -u
mkdir -p /src /work && cp -a /src_ro/. /src/ 2>/dev/null
cp /fbv3/build.sh /src/build.sh && chmod +x /src/build.sh
{harness_copies}
cd /src
{command} > /out/.fbv3_build.log 2>&1; rc=$?
chown -R {uid_gid} /out 2>/dev/null
exit $rc
"""


def script_for(recipe: dict, names) -> str:
    """One build script (``install`` is already in the image): ``common`` once, then every link block in parallel in its own subshell."""
    parts = ["#!/bin/bash", "set -e", 'echo common > "$OUT/.fbv3-phase"', recipe["common"],
             'echo links > "$OUT/.fbv3-phase"', "set +e", "fbv3_failed=0", "fbv3_pids=()"]
    for index, name in enumerate(names):
        parts += ["(", "set -e", recipe["links"][name], f') >"$OUT/.fbv3-link-{index}".log 2>&1 &', 'fbv3_pids+=("$!")']
    for index, _ in enumerate(names):
        prefix = f'"$OUT/.fbv3-link-{index}"'
        parts += [f'wait "${{fbv3_pids[{index}]}}"', "fbv3_rc=$?", f'echo "$fbv3_rc" >{prefix}.rc',
                  f"cat {prefix}.log", 'if [ "$fbv3_rc" -ne 0 ]; then fbv3_failed=1; fi']
    return "\n".join([*parts, 'exit "$fbv3_failed"']) + "\n"


def syntax_errors(recipe: dict) -> list[str]:
    """What bash rejects in each block, without running anything."""
    errors = []
    for name, block in (("install", recipe["install"]), ("common", recipe["common"]), *recipe["links"].items()):
        checked = subprocess.run(["bash", "-n"], input=block, capture_output=True, text=True, timeout=30)
        if checked.returncode:
            errors.append(f"{name}: {checked.stderr.strip()[:1000]}")
    return errors


LIBRARY_CHECK_TIMEOUT_S = 120


@dataclass
class HarnessBuild(BuildResult):
    failure_stage: str = ""  # source | link | common | mapping | install


@dataclass(frozen=True)
class HarnessSource:
    harness: str
    version: int
    path: str
    code: str
    binary: str
    parts: dict[str, str] = field(default_factory=dict)  # further files beside ``path``

    @classmethod
    def of(cls, harness: str, version) -> "HarnessSource":
        return cls(harness, version.number, version.path, Path(version.source_path).read_text(), version.binary,
                   {Path(p).name: Path(p).read_text() for p in version.extra_sources})

    @property
    def part_paths(self) -> dict[str, str]:
        return {str(PurePosixPath(self.path).with_name(name)): text for name, text in self.parts.items()}

    def __post_init__(self):
        path = PurePosixPath(self.path)
        if (not self.code.strip() or not path.name or str(path) != self.path or '..' in path.parts
                or path.is_absolute()
                or path.suffix not in ('.c', '.cc', '.cpp', '.cxx', '.C', '.java')
                or any(c in self.path for c in '\0\n:')):
            raise ValueError("Expected harness source and a normalized C, C++ or Java path")
        if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.+-]*', self.binary):
            raise ValueError("Invalid target executable name")
        if not all(is_part(name, path.name) for name in self.parts):
            raise ValueError("Invalid name of a further harness file")

    def identity(self):
        return dict(harness=self.harness, version=self.version, path=self.path, binary=self.binary,
                    sha256=hashlib.sha256(self.code.encode()).hexdigest(),
                    parts={name: hashlib.sha256(text.encode()).hexdigest() for name, text in self.part_paths.items()})


def diagnostics(log, item, *, isolated=False):
    """Only compiler diagnostics anchored to this harness's own files."""
    path = '/src/' + item.path
    own = [item.path, *item.part_paths]
    paths = ['/src/' + name for name in own]
    if isolated:
        paths += [prefix + name for name in own for prefix in ('', './')]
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
        elif active and path.endswith(".java") and (line.startswith(" ") or line.strip() == "^"):
            errors.append(line)  # javac explains an error below it: the code, a caret, symbol, location
        elif isolated and active and re.match(r"[^:]+[.](?:h|hpp|hh|hxx|inc):[0-9]+(?::[0-9]+)?: note:", line):
            # Clang explains argument type mismatches at the declaration in
            # a header. Keep these only for a proven per-harness command block.
            notes.append(line)
    return "\n".join(errors if path.endswith(".java") else dict.fromkeys(errors + notes))[:6000]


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
        results[item.harness] = (int(value), saved.read_text(errors="replace"), saved)
    return results


def missing_libraries(out, names, *, image, run_id, stopped=None) -> dict[str, list[str]]:
    """The shared libraries each target cannot find once its build output lies somewhere else than /out, as it does when it runs."""
    command = 'for name in "$@"; do echo "target $name"; ldd "/built/$name" 2>&1; done'
    argv = ["docker", "run", "--rm", "--network", "none", "--entrypoint", "bash", *docker.label_args(run_id, "build", ""),
            *docker.resource_args(1024, 1), *docker.bind_mount(out, "/built", "ro"), image, "-c", command, "ldd", *names]
    proc = docker.run_container(argv, timeout=LIBRARY_CHECK_TIMEOUT_S, stopped=stopped)
    missing, name = {}, ""
    for line in proc.stdout.decode(errors="replace").splitlines():
        if line.startswith("target "):
            name = line.removeprefix("target ")
        elif match := re.match(r"\s*(\S+) => not found", line):
            missing.setdefault(name, []).append(match.group(1))
    return missing


def build_batch(items, *, image, source_dir, recipe, build_dir, sanitizer, engine, language,
                context_guidance, run_id, timeout_s, memory_mb, cpus, stopped, package=None):
    """Run ``recipe`` once in a fresh container and report on every harness separately.

    ``package(out, item)`` turns what a Java link block compiled into the runnable
    target and raises ConfigError when something is missing."""
    java = language in ("java", "jvm")
    remaining_timeout(timeout_s, stopped=stopped)
    if not items or any(len({getattr(i, key) for i in items}) != len(items) for key in ("harness", "path", "binary")):
        raise ValueError("Expected harnesses with unique names, paths and executables")
    out, stage = build_dir / "out", build_dir / "stage"
    out.mkdir(parents=True)
    stage.mkdir()
    markers = {i.harness: 'FBV3MARK-' + uuid.uuid4().hex for i in items}
    manifest = [dict(i.identity(), marker=markers[i.harness]) for i in items]
    (build_dir / 'inputs.json').write_text(json.dumps(manifest, indent=2))
    copies, staged = [], {}
    for n, item in enumerate(items):
        src = stage / f'h{n}{Path(item.path).suffix}'
        src.write_text(item.code if java else inject_marker(
            instrument(item.code, enabled=context_guidance, engine=engine), markers[item.harness]))
        files = {item.path: src}
        for m, (name, text) in enumerate(item.part_paths.items()):
            files[name] = stage / f'h{n}p{m}{Path(name).suffix}'
            files[name].write_text(text)
        staged[item.harness] = {name: sha256(file) for name, file in files.items()}
        for name, file in files.items():
            target = PurePosixPath('/src') / name
            copies.append(f'mkdir -p {shlex.quote(str(target.parent))} && cp /fbv3/{file.name} {shlex.quote(str(target))} || exit 1')
    (stage / 'build.sh').write_text(recipe)
    volumes = [arg for host, guest, mode in ((source_dir, '/src_ro', 'ro'), (stage, '/fbv3', 'ro'))
               for arg in docker.bind_mount(host, guest, mode)]
    script = SCRIPT.format(harness_copies='\n'.join(copies), uid_gid=docker.uid_gid(),
                           command='bash /src/build.sh' if java else 'compile')
    environment = (dict(SRC='/src', OUT='/out', WORK='/work', JAZZER_HOME='/opt/jazzer') if java else
                   dict(FUZZING_ENGINE=engine, SANITIZER=sanitizer, ARCHITECTURE='x86_64',
                        ASAN_OPTIONS="detect_leaks=0",  # the leak check of a configure test that forbids open files never ends
                        FUZZING_LANGUAGE='c++' if language == 'c++' else 'c'))
    argv = ['docker', 'run', '--rm', '--entrypoint', 'bash', *docker.label_args(run_id, 'build', ''),
            *docker.resource_args(memory_mb, cpus, 4096), *docker.build_environment(memory_mb, cpus),
            *[arg for key, value in environment.items() for arg in ('-e', f'{key}={value}')],
            *volumes, *docker.bind_mount(out, '/out'),
            image, '-c', docker.BUILD_PREFIX + script]
    proc = docker.run_container(argv, timeout=timeout_s, stopped=stopped)
    log_path = build_dir / 'build.log'
    raw = out / '.fbv3_build.log'
    log = raw.read_text(errors='replace') if raw.is_file() else ''
    log += proc.stderr.decode(errors='replace')
    log_path.write_text(log)
    raw.unlink(missing_ok=True)
    phase = out / ".fbv3-phase"
    in_common = (phase.is_file() and not phase.is_symlink()
                 and phase.read_bytes() == b"common\n")
    phase.unlink(missing_ok=True)
    links = _link_results(out, items)
    matches = {i.harness: [] for i in items}
    unpackaged = {}
    for item in items if java else ():
        if item.harness in links and not links[item.harness][0]:
            try:
                package(out, item)
                matches[item.harness].append(item.binary)
            except ConfigError as exc:
                unpackaged[item.harness] = str(exc)
    for name in () if java else fuzz_targets(out):
        binary = out / name
        if binary.is_symlink():
            continue
        data = binary.read_bytes()
        owners = [harness for harness, marker in markers.items() if marker.encode() in data]
        if len(owners) == 1:
            matches[owners[0]].append(name)
    results = {}
    infra = classify_infra(log, proc.returncode) if proc.returncode else ""
    errors = {i.harness: diagnostics(log, i) for i in items} if proc.returncode and not links else {}
    # A known sibling failure can leave valid earlier executables. An unexplained
    # nonzero exit could mean any build step failed, including runtime packaging.
    explained = len(links) == len(items) and any(rc for rc, _, _ in links.values())
    if explained and proc.returncode == 1:
        # One link's resource failure must not invalidate its successful siblings.
        infra = ""
    unexplained = proc.returncode and not (explained or (not links and any(errors.values())))
    built = [i.binary for i in items if i.binary in matches[i.harness]]
    missing = missing_libraries(out, built, image=image, run_id=run_id, stopped=stopped) if built and not java else {}
    for item in items:
        marked = matches[item.harness]
        result = HarnessBuild(False, sanitizer, str(out), log_path=str(log_path))
        results[item.harness] = result
        if infra:
            result.infra = result.error = infra
            continue
        if in_common:
            result.failure_stage = "common"
            result.error = "shared project build stopped before linking"
            result.log_excerpt = excerpt(log)
            continue
        own = errors.get(item.harness)
        if item.harness in links:
            rc, link_log, saved_log = links[item.harness]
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
        if item.binary not in marked:
            result.failure_stage = "mapping"
            result.error = (unpackaged.get(item.harness)
                            or f'the link block did not produce $OUT/{item.binary} from /src/{item.path}')
            if len(items) == 1:
                result.log_excerpt = excerpt(log)
            continue
        try:
            declared_runtime_files(out, item.binary)
        except ValueError as exc:
            result.failure_stage = "link"
            result.error = f"{exc}; list files below $OUT, relative to it"
            continue
        if item.binary in missing:
            result.failure_stage = "link"
            result.error = (f"$OUT/{item.binary} cannot start: {', '.join(missing[item.binary])} not found. The build output is moved "
                            "before the target runs, so a run path below /out does not work: link the project statically, or keep "
                            "its libraries below $OUT and link with -Wl,-rpath,'$ORIGIN/<their directory relative to $OUT>'")
            continue
        result.binary = item.binary
        record(out, result.binary, log=log, recipe=recipe, image=image, sanitizer=sanitizer,
               engine=engine, language=language, marker=markers[item.harness],
               provided_sources={item.path: item.identity()['sha256'], **item.identity()['parts']}, staged_sources=staged[item.harness])
        result.ok = True
    if not java:
        prune_out(out, {r.binary for r in results.values() if r.ok})
    return results
