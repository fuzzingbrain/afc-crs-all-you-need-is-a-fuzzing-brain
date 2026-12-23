"""Fuzzer containers and the crash monitor.

A fuzzer runs in its own container from the runner image, with the ASan build
at /out (read-only), a corpus at /corpus and a crashes dir at /crashes. Fork
mode keeps fuzzing past each crash and re-reads the corpus the agents drop
seeds into (``-reload=1``). AFL-driver builds are driven by their own
``/out/afl-fuzz``; they import the live agent corpus and preserve their queue
and crashes in the shared corpus and flat crashes directory.

The monitor polls the crashes dirs, reproduces each new artifact once to get a
sanitizer report, computes the crash signature and records distinct crashes in
the store.
"""

from __future__ import annotations

import logging
import hashlib
import re
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from fbv3.fuzz import signature as sigmod
from fbv3.budget import BudgetExpired, remaining_timeout
from fbv3.config import ConfigError
from fbv3.sandbox import docker

logger = logging.getLogger(__name__)

ASAN_OPTIONS = "detect_leaks=0:symbolize=1:abort_on_error=0:handle_abort=1:allocator_may_return_null=1"
UBSAN_OPTIONS = "halt_on_error=1:print_stacktrace=1"
CONTEXT_EVENT = ".fbv3-context-selections"
# libFuzzer names an artifact after what happened to it. "crash-" is the only
# one that can be a memory-safety bug; the others say up front that they are
# not, and reproducing them would cost a container each (a timeout costs the
# whole per-input budget) to learn what the name already said.
CRASH_PREFIXES = ("crash-",)
NOT_A_BUG_PREFIXES = {"timeout-": "timeout", "oom-": "out-of-memory", "leak-": "leak"}
# Classes the sanitizer reports that are about the environment, not the code:
# exhausting the allocator under a memory cap, and leaks (which the run turns
# off anyway). "allocation-size-too-big" is NOT here -- an unchecked size
# reaching the allocator is a real defect.
NOT_A_BUG_CLASSES = ("out-of-memory", "memory-leak")

AFL_BASE_ENV = {
    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1", "AFL_SKIP_CRASHES": "1", "AFL_SKIP_CPUFREQ": "1",
    "AFL_TRY_AFFINITY": "1", "AFL_FAST_CAL": "1", "AFL_FORKSRV_INIT_TMOUT": "30000",
    "AFL_IGNORE_PROBLEMS": "1", "AFL_IGNORE_UNKNOWN_ENVS": "1", "AFL_NO_UI": "1",
    "AFL_IMPORT_FIRST": "1", "AFL_FINAL_SYNC": "1", "AFL_SYNC_TIME": "1",
}
AFL_SANITIZER_ENV = {
    "address": {"ASAN_OPTIONS": "abort_on_error=1:symbolize=0:detect_odr_violation=0:detect_leaks=0"},
    "memory": {"MSAN_OPTIONS": "exit_code=86:symbolize=0", "AFL_CRASH_EXITCODE": "86"},
    "undefined": {"UBSAN_OPTIONS": "halt_on_error=1:abort_on_error=1:symbolize=0"},
}
STAT_RE = re.compile(r"\bcov:\s*(\d+)\s+ft:\s*(\d+).*?exec/s:?\s*(\d+)")


def is_afl_target(build_out: Path, binary: str) -> bool:
    if not (build_out / "afl-fuzz").is_file():
        return False
    try:
        data = (build_out / binary).read_bytes()
    except OSError:
        return False
    return any(m in data for m in (b"__AFL_SHM_ID", b"__afl_persistent", b"afl_driver.cpp", b"__AFL_FUZZ_TESTCASE"))


@dataclass
class FuzzerSpec:
    name: str
    image: str
    build_out: Path
    binary: str
    corpus: Path
    crashes: Path
    fork: int = 1
    rss_limit_mb: int = 2048
    per_input_timeout_s: int = 25
    max_total_time: int = 0
    max_len: int = 0
    engine: str = "libfuzzer"
    sanitizer: str = "address"
    memory_mb: int = 4096
    cpus: float = 2.0
    dict_file: str = ""  # container path, e.g. /out/<binary>.dict
    context_dir: Path | None = None


class Fuzzer:
    def __init__(self, spec: FuzzerSpec, run_id: str = "", *, on_exit: Callable[[dict], None] | None = None):
        self.spec = spec
        self.run_id = run_id
        self.container = f"fbv3-fz-{spec.name}-{uuid.uuid4().hex[:8]}"
        self.log = spec.crashes.parent / "fuzzer.log"
        self._proc: subprocess.Popen | None = None
        self._afl_stop = threading.Event()
        self._afl_thread: threading.Thread | None = None
        self._afl_seen: set[str] = set()
        self._afl_corpus_seen: dict[Path, tuple[int, int]] = {}
        self._afl_input_seen: dict[Path, tuple[int, int]] = {}
        self._afl_known_hashes: set[str] = set()
        self._afl_next_id = 0
        self._stop_lock = threading.Lock()
        self._on_exit = on_exit
        self._exit_reported = False
        self._stopping = False
        self._auto_max_len = 0
        self.effective_max_len = 0
        self._engine_deadline: float | None = None

    def _largest_input(self) -> int:
        largest = 0
        for path in self.spec.corpus.iterdir():
            try:
                if path.is_file():
                    largest = max(largest, path.stat().st_size)
            except FileNotFoundError:
                continue
        return largest

    def argv(self) -> list[str]:
        s = self.spec
        dictionary = s.dict_file or (f"/out/{s.binary}.dict"
            if (s.build_out / (s.binary + ".dict")).is_file() else "")
        s.corpus.mkdir(parents=True, exist_ok=True)
        s.crashes.mkdir(parents=True, exist_ok=True)
        base = ["docker", "run", "--rm", "--name", self.container, "--entrypoint", "",
                *docker.label_args(self.run_id, "fuzzer"), "--user", docker.uid_gid(), "-e", "HOME=/tmp",
                "--network", "none", *docker.resource_args(s.memory_mb, s.cpus), *docker.sanitizer_args()]
        if s.context_dir is not None:
            base += [*docker.bind_mount(s.context_dir, "/context", "ro"), "-e", "FBV3_CONTEXT_DIR=/context",
                     "-e", "FBV3_CONTEXT_EVENT=/crashes/" + CONTEXT_EVENT]
            if s.engine == "afl":
                from fbv3.build.afl_context import LIBRARY
                if (s.context_dir / LIBRARY).is_file():
                    base += ["-e", "AFL_CUSTOM_MUTATOR_LIBRARY=/context/" + LIBRARY]
                else:
                    modules = Path(__file__).resolve().parents[1] / "tools/container"
                    base += [*docker.bind_mount(modules, "/opt/fbv3-context", "ro"),
                             "-e", "PYTHONPATH=/opt/fbv3-context", "-e", "AFL_PYTHON_MODULE=fbv3_afl_context"]
        if s.engine == "afl":
            afl_in, afl_out = s.crashes.parent / "afl_in", s.crashes.parent / "afl_out"
            afl_in.mkdir(parents=True, exist_ok=True)
            afl_out.mkdir(parents=True, exist_ok=True)
            peer = afl_out / "fbv3" / "queue"
            peer.mkdir(parents=True, exist_ok=True)
            saved_ids = [int(match.group(1)) for path in peer.iterdir()
                         if (match := re.match(r"id:([0-9]+),", path.name))]
            self._afl_next_id = max(saved_ids, default=-1) + 1
            for f in s.corpus.iterdir():
                if f.is_file():
                    shutil.copyfile(f, afl_in / f.name)
                    with f.open("rb") as stream:
                        self._afl_known_hashes.add(hashlib.file_digest(stream, "sha256").hexdigest())
                    stat = f.stat()
                    self._afl_input_seen[f] = (stat.st_mtime_ns, stat.st_size)
            (afl_in / "_fbv3_min_seed").write_bytes(b"\x00")
            env = {**AFL_BASE_ENV, **AFL_SANITIZER_ENV.get(s.sanitizer, AFL_SANITIZER_ENV["address"])}
            for k, v in env.items():
                base += ["-e", f"{k}={v}"]
            cmd = ["/out/afl-fuzz"]
            if s.max_total_time > 0:
                cmd += ["-V", str(s.max_total_time)]
            cmd += ["-t", f"{s.per_input_timeout_s * 1000}+", "-m", "none", "-i", "/afl_in", "-o", "/afl_out",
                    "-M", "default"]
            if dictionary:
                cmd += ["-x", dictionary]
            cmd += ["--", f"/out/{s.binary}"]
            return base + [*docker.bind_mount(s.build_out, "/out", "ro"), *docker.bind_mount(afl_in, "/afl_in"),
                           *docker.bind_mount(afl_out, "/afl_out"), *docker.bind_mount(s.crashes, "/crashes"), s.image, *cmd]
        rss = docker.fuzzer_rss_limit(s.memory_mb, s.rss_limit_mb, s.fork)
        largest = self._largest_input()
        max_len = s.max_len or max(4096, largest, self._auto_max_len)
        if not 0 < max_len <= 2147483647:
            raise ConfigError("the initial corpus exceeds libFuzzer's input-size range; "
                              "select a smaller corpus or set directed.libfuzzer_max_len")
        if largest > max_len:
            logger.warning("%s: the configured %d-byte input limit is smaller than the largest "
                           "saved seed (%d bytes); its original bytes are preserved", s.name, max_len, largest)
        logger.info("%s: libFuzzer input limit %d bytes; largest initial seed %d bytes", s.name, max_len, largest)
        self.effective_max_len = max_len
        # ASan's default 256 MiB quarantine can exhaust a small coordinator
        # without the target retaining any live allocations. Keep a nonzero
        # quarantine during the hunt; independent replay uses ASAN_OPTIONS.
        quarantine = min(256, max(1, rss // 8))
        base += ["-e", f"ASAN_OPTIONS={ASAN_OPTIONS}:quarantine_size_mb={quarantine}", "-e", f"UBSAN_OPTIONS={UBSAN_OPTIONS}",
                 *docker.bind_mount(s.build_out, "/out", "ro"), *docker.bind_mount(s.corpus, "/corpus"),
                 *docker.bind_mount(s.crashes, "/crashes"), s.image,
                 f"/out/{s.binary}", "/corpus", "-artifact_prefix=/crashes/", f"-fork={s.fork}",
                 "-ignore_crashes=1", "-ignore_timeouts=1", "-ignore_ooms=1", "-detect_leaks=0", "-reload=1",
                 f"-rss_limit_mb={rss}", f"-timeout={s.per_input_timeout_s}", f"-max_len={max_len}", "-print_final_stats=1"]
        if dictionary:
            base.append(f"-dict={dictionary}")
        if s.max_total_time > 0:
            base.append(f"-max_total_time={s.max_total_time}")
        return base

    def start(self) -> None:
        argv = self.argv()
        if self._engine_deadline is None and self.spec.max_total_time > 0:
            self._engine_deadline = time.monotonic() + self.spec.max_total_time
        self.log.parent.mkdir(parents=True, exist_ok=True)
        self._logf = self.log.open("w", encoding="utf-8")
        self._logf.write("$ " + " ".join(argv) + "\n\n")
        self._logf.flush()
        self._proc = subprocess.Popen(argv, stdout=self._logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        if self._on_exit is not None:
            threading.Thread(target=self._watch_exit, args=(self._proc,), daemon=True,
                             name=f"fuzzer-exit-{self.spec.name}").start()
        if self.spec.engine == "afl":
            self._afl_thread = threading.Thread(target=self._afl_sync_loop, daemon=True)
            self._afl_thread.start()

    def running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def initialized(self) -> bool:
        """Whether the real engine has reported loading or executing its target."""
        try:
            if self.spec.engine == "afl":
                for path in (self.spec.crashes.parent / "afl_out").rglob("fuzzer_stats"):
                    if re.search(r"(?m)^execs_done\s*:\s*[1-9][0-9]*\s*$", path.read_text(errors="replace")):
                        return True
            with self.log.open("rb") as stream:
                start = stream.read(65536)
            return (b"All set and ready to roll" in start if self.spec.engine == "afl" else
                    b"INFO: Loaded" in start)
        except OSError:
            return False

    def _watch_exit(self, process) -> None:
        process.wait()
        with self._stop_lock:
            self._report_exit_locked(expected=process)

    def _report_exit_locked(self, *, expected=None) -> None:
        if expected is not None and expected is not self._proc:
            return
        if self._stopping or self._exit_reported or self._proc is None or self._on_exit is None:
            return
        code = self._proc.poll()
        if code is None:
            return
        self._exit_reported = True
        from fbv3.fuzz.replay_status import failure_reason
        try:
            with self.log.open("rb") as stream:
                stream.seek(0, 2)
                stream.seek(max(0, stream.tell() - 4096))
                tail = stream.read().decode("utf-8", "replace")
        except OSError:
            tail = ""
        reason = failure_reason(tail, code).replace("replay", "fuzzer")
        self._on_exit({"name": self.spec.name, "exit_code": code,
                       "reason": reason or "fuzzer exited before the stage finished",
                       "log": str(self.log.resolve())})

    def refresh_inputs(self, *, deadline: float | None = None, stopped: threading.Event | None = None) -> dict | None:
        """Restart auto-sized libFuzzer when a later seed exceeds its live cap."""
        if self.spec.engine != "libfuzzer" or self.spec.max_len:
            return None
        with self._stop_lock:
            if self._stopping or not self.running() or stopped is not None and stopped.is_set():
                return None
            limits = [value for value in (deadline, self._engine_deadline) if value is not None]
            until = min(limits) if limits else None
            if until is not None and until - time.monotonic() < 10:
                return None
            largest = self._largest_input()
            if largest <= self.effective_max_len:
                return None
            if largest > 2147483647:
                raise ConfigError("a new corpus input exceeds libFuzzer's input-size range")
            before = self.effective_max_len
            self._stop()
            if self._exit_reported or stopped is not None and stopped.is_set():
                return None
            if until is not None and until - time.monotonic() < 1:
                return None
            previous = self.log.with_name("fuzzer-before-restart-" + uuid.uuid4().hex[:12] + ".log")
            self.log.rename(previous)
            self._auto_max_len = min(2147483647, max(largest, before * 2))
            if self._engine_deadline is not None:
                self.spec.max_total_time = max(1, int(self._engine_deadline - time.monotonic()))
            self.container = f"fbv3-fz-{self.spec.name}-{uuid.uuid4().hex[:8]}"
            self._stopping, self._exit_reported = False, False
            self.start()
            return {"previous_limit": before, "input_limit": self.effective_max_len,
                    "largest_input": largest, "previous_log": str(previous.resolve())}

    def _afl_sync_loop(self) -> None:
        while not self._afl_stop.wait(4.0):
            self._afl_sync()
        self._afl_sync()

    def _afl_sync(self) -> None:
        out = self.spec.crashes.parent / "afl_out"
        for directory in (out / "default" / "queue", out / "queue"):
            if not directory.is_dir():
                continue
            for path in directory.iterdir():
                if path.is_symlink() or not path.is_file() or path.name == "README.txt":
                    continue
                temporary = None
                try:
                    stat = path.stat()
                    version = (stat.st_mtime_ns, stat.st_size)
                    if self._afl_corpus_seen.get(path) == version:
                        continue
                    data = path.read_bytes()
                    digest = hashlib.sha256(data).hexdigest()
                    target = self.spec.corpus / ("afl-" + digest)
                    if not target.is_file() or target.is_symlink():
                        # Keep a partial copy outside the directory AFL scans.
                        temporary = self.spec.corpus.parent / (".afl-import-" + uuid.uuid4().hex)
                        with temporary.open("xb") as stream:
                            stream.write(data)
                        temporary.replace(target)
                    self._afl_corpus_seen[path] = version
                    self._afl_known_hashes.add(digest)
                except OSError as exc:
                    logger.debug("preserving AFL queue input %s: %s", path, exc)
                finally:
                    if temporary is not None:
                        temporary.unlink(missing_ok=True)
        self._afl_send_seeds(out)
        for d in (out / "default" / "crashes", out / "crashes"):
            if not d.is_dir():
                continue
            for f in d.iterdir():
                if f.is_file() and f.name != "README.txt" and f.name not in self._afl_seen:
                    self._afl_seen.add(f.name)
                    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", f.name)
                    shutil.copyfile(f, self.spec.crashes / f"crash-afl-{safe}")

    def _afl_send_seeds(self, out: Path) -> None:
        # AFL's foreign-directory mode identifies new inputs by whole-second
        # mtimes. A normal peer queue uses increasing IDs and cannot lose a
        # seed because it arrived in the same second as the previous sync.
        peer = out / "fbv3" / "queue"
        peer.mkdir(parents=True, exist_ok=True)
        for path in self.spec.corpus.iterdir():
            if path.is_symlink() or not path.is_file():
                continue
            temporary = None
            try:
                stat = path.stat()
                version = (stat.st_mtime_ns, stat.st_size)
                if self._afl_input_seen.get(path) == version:
                    continue
                data = path.read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                if data and digest not in self._afl_known_hashes:
                    target = peer / f"id:{self._afl_next_id:06d},orig:fbv3-{digest}"
                    temporary = peer.parent / (".afl-import-" + uuid.uuid4().hex)
                    with temporary.open("xb") as stream:
                        stream.write(data)
                    temporary.replace(target)
                    self._afl_next_id += 1
                    self._afl_known_hashes.add(digest)
                self._afl_input_seen[path] = version
            except OSError as exc:
                logger.debug("sending generated input %s to AFL: %s", path, exc)
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)

    def stats(self) -> dict:
        """The last cov/ft/exec_s line libFuzzer printed."""
        try:
            tail = self.log.read_text(errors="replace").splitlines()[-200:]
        except OSError:
            return {}
        for line in reversed(tail):
            m = STAT_RE.search(line)
            if m:
                return {"edges": int(m.group(1)), "features": int(m.group(2)), "exec_s": int(m.group(3))}
        return {}

    def stop(self) -> None:
        with self._stop_lock:
            self._stop()

    def _stop(self) -> None:
        # Record an exit that already happened before intentional cleanup.
        # The watcher must never label our own docker rm as a runtime failure.
        self._report_exit_locked()
        self._stopping = True
        if self._afl_thread is not None:
            self._afl_stop.set()
            self._afl_thread.join(timeout=15)
            self._afl_thread = None
        if self._proc is not None:
            # Stop a client that may still be creating its container. Removing
            # an as-yet nonexistent name first can otherwise leave it running
            # after the target budget ends.
            if self._proc.poll() is None:
                self._proc.terminate()
            docker.run(["docker", "rm", "-f", "-v", self.container], timeout=60)
            try:
                self._proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)
            docker.run(["docker", "rm", "-f", "-v", self.container], timeout=60)
            self._proc = None
        if self.spec.engine == "afl":
            # The engine may have produced its final inputs after the sync
            # thread was joined. Preserve that last batch after it has exited.
            self._afl_sync()
        try:
            self._logf.close()
        except Exception:  # noqa: BLE001
            pass


def reproduce(*, image: str, build_out: Path, binary: str, artifact: Path, afl: bool = False,
              run_id: str = "", timeout_s: int = 120, stopped=None) -> tuple[str, int]:
    """Run the target once on an input; its combined output and its exit code.

    The exit code is returned because the output alone can be silent: a crash
    that outruns its own signal handler prints nothing, and then how the
    process died is the only evidence there is.
    """
    argv = ["docker", "run", "--rm", "--entrypoint", "", *docker.label_args(run_id, "repro"),
            "--user", docker.uid_gid(), "-e", "HOME=/tmp", "--network", "none",
            "-e", f"ASAN_OPTIONS={ASAN_OPTIONS}", "-e", f"UBSAN_OPTIONS={UBSAN_OPTIONS}",
            *docker.resource_args(4096, 2.0), *docker.sanitizer_args(),
            *docker.bind_mount(build_out, "/out", "ro"), *docker.bind_mount(artifact, "/input", "ro"), image]
    argv += [f"/out/{binary}", "/input"] if afl else [f"/out/{binary}", "-runs=1", "-timeout=30", "/input"]
    proc = docker.run_container(argv, timeout=timeout_s, **({"stopped": stopped} if stopped is not None else {}))
    return (proc.stderr + proc.stdout).decode("utf-8", "replace"), proc.returncode


class CrashMonitor:
    """Polls crashes dirs; reproduces, signs and de-duplicates new artifacts."""

    def __init__(self, *, harness: str, version: int, store, image: str, build_out: Path, binary: str,
                 harness_names: list[str], save_dir: Path, run_id: str = "", afl: bool = False,
                 poll_s: float = 5.0, on_new: Callable[[dict], None] | None = None,
                 deadline: float | None = None, stopped=None, raw_dir: Path | None = None):
        self.harness, self.version, self.store, self.image = harness, version, store, image
        self.build_out, self.binary, self.harness_names = build_out, binary, harness_names
        self.save_dir, self.run_id, self.afl, self.poll_s = save_dir, run_id, afl, poll_s
        self.on_new = on_new or (lambda rec: None)
        self.deadline, self.stopped, self.raw_dir = deadline, stopped, raw_dir
        self._watch: list[tuple[str, Path]] = []
        self._seen: set[str] = set()
        self._preserved: set[tuple[str, str]] = set()
        self._runtime_preserved = False
        self._stop = threading.Event()
        self._abort_scan = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self.new_crashes = 0
        self.completed_replays = 0
        self.skipped: dict[str, int] = {}

    def watch(self, source: str, crashes: Path) -> None:
        with self._lock:
            self._watch.append((source, crashes))

    def start(self) -> None:
        self.save_dir.mkdir(parents=True, exist_ok=True)
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(self.poll_s):
            self.scan()
        if not self._abort_scan.is_set():
            self.scan()

    def scan(self) -> None:
        with self._lock:
            targets = list(self._watch)
        for source, d in targets:
            if not d.is_dir():
                continue
            for art in sorted(d.iterdir()):
                if self._abort_scan.is_set():
                    return
                try:
                    remaining_timeout(1, self.deadline, self.stopped)
                except BudgetExpired:
                    return
                key = f"{source}:{art.name}"
                if not art.is_file() or key in self._seen:
                    continue
                named = next((w for p, w in NOT_A_BUG_PREFIXES.items() if art.name.startswith(p)), "")
                if named:
                    self._seen.add(key)
                    self.skipped[named] = self.skipped.get(named, 0) + 1
                    continue
                if not art.name.startswith(CRASH_PREFIXES):
                    continue
                self._seen.add(key)
                try:
                    self.handle(source, art)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("crash handling failed for %s: %s", art, exc)

    def handle(self, source: str, art: Path, vh_id: str | None = None, output: str | None = None,
               exit_code: int | None = None, replay_deadline: float | None = None) -> dict | None:
        raw = None
        if self.raw_dir is not None:
            from fbv3 import crash_inputs
            with self._lock:
                if not self._runtime_preserved:
                    crash_inputs.preserve_runtime(self.raw_dir, build_out=self.build_out,
                                                  binary=self.binary, image=self.image)
                    self._runtime_preserved = True
                raw, _ = crash_inputs.preserve(self.raw_dir, art, source=source, harness=self.harness,
                                               binary=self.binary, vh_id=vh_id)
                self._preserved.add((source, str(art.absolute())))
            art = raw
        if output is None:
            try:
                deadline = min((value for value in (self.deadline, replay_deadline) if value is not None), default=None)
                timeout = remaining_timeout(120, deadline, self.stopped)
            except BudgetExpired:
                self.store.emit("artifact_deferred", harness=self.harness, source=source, artifact=str(art), vh_id=vh_id)
                return None
            output, exit_code = reproduce(
                image=self.image, build_out=self.build_out, binary=self.binary, artifact=art,
                afl=self.afl, run_id=self.run_id, timeout_s=timeout,
                **({"stopped": self.stopped} if self.stopped is not None else {}))
        if raw is not None:
            from fbv3 import crash_inputs
            with self._lock:
                metadata = raw.with_suffix(".json")
                record = crash_inputs.read(metadata)
                record.update(exit_code=exit_code)
                crash_inputs.write(metadata, record)
                raw.with_suffix(".log").write_text(output, encoding="utf-8")
        sig = sigmod.compute_signature(output, harness_names=self.harness_names, exit_code=exit_code)
        # A timeout or an out-of-memory prints a stack too, so frames alone do not
        # make a bug: without a sanitizer class this artifact is a slow or greedy
        # input, worth knowing about but not a crash.
        if not sig or not sig.crash_class or sig.crash_class in NOT_A_BUG_CLASSES:
            from fbv3.fuzz.replay_status import failure_reason
            incomplete = failure_reason(output, exit_code)
            if incomplete:
                self.store.emit("artifact_deferred", harness=self.harness, source=source, artifact=str(art),
                                vh_id=vh_id, reason=incomplete, exit_code=exit_code)
                logger.info("%s from %s: %s; saved for another replay", art.name, source, incomplete)
                return None
            why = ("timeout" if ("libFuzzer: timeout" in output or
                                 "libFuzzer: deadly signal (timeout)" in output) else
                   sig.crash_class if sig and sig.crash_class in NOT_A_BUG_CLASSES else
                   "out-of-memory" if "out-of-memory" in output else
                   f"clean exit {exit_code}" if exit_code else "no sanitizer report")
            self.skipped[why] = self.skipped.get(why, 0) + 1
            self.store.emit("artifact_skipped", harness=self.harness, source=source, reason=why,
                            artifact=str(art), vh_id=vh_id)
            if raw is not None:
                self._complete_raw(raw, reason=why)
            logger.info("%s from %s is a %s, not a crash", art.name, source, why)
            return None
        # Agent sessions can reuse names such as crash.bin for different bytes.
        # Include the content hash so their reproduction inputs cannot collide.
        with art.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            saved = self.save_dir / f"{sig.short}-{digest}.bin"
            stream.seek(0)
            with self._lock:
                if saved.is_symlink():
                    raise ValueError("saved crash input must not be a symbolic link")
                try:
                    with saved.open("xb") as destination:
                        shutil.copyfileobj(stream, destination)
                except FileExistsError:
                    with saved.open("rb") as existing:
                        if hashlib.file_digest(existing, "sha256").hexdigest() != digest:
                            raise ValueError("saved crash input no longer matches its content hash")
                log = saved.with_name(saved.name + ".log")
                if log.exists():
                    log = saved.with_name(f"{saved.stem}-{hashlib.sha256(output.encode()).hexdigest()}.log")
                try:
                    with log.open("x", encoding="utf-8") as destination:
                        destination.write(output)
                except FileExistsError:
                    pass
        cycle = (sigmod.recursion_cycle(output, self.harness_names)
                 if sig.crash_class in ("stack-overflow", "segv") else [])
        crash_id, new = self.store.add_crash(
            self.harness, self.version, sig.key, sig.short, crash_class=sig.crash_class, source=source, vh_id=vh_id,
            artifact=str(saved), top_frames=[list(f) for f in sig.frames[:5]], cycle=cycle,
            source_frames=sigmod.source_frames(output, self.harness_names),
            recursion_locations=sorted(sigmod.recursion_locations({"cycle": cycle, "output_tail": output})),
            in_harness=sigmod.in_harness(output, self.harness_names), output_tail=output[-8000:],
            **sigmod.java_cycle(output))
        rec = {"crash_id": crash_id, "new": new, "signature": sig.short, "key": sig.key,
               "crash_class": sig.crash_class, "describe": sig.describe(), "artifact": str(saved)}
        if new:
            self.new_crashes += 1
            (self.save_dir / f"{sig.short}.txt").write_text(output)
            logger.info("new crash [%s] %s from %s", sig.short, sig.describe(), source)
            self.on_new(rec)
        if raw is not None:
            self._complete_raw(raw, crash_id=crash_id, signature=sig.short)
        return rec

    def _complete_raw(self, raw: Path, **fields) -> None:
        from fbv3 import crash_inputs
        with self._lock:
            metadata = raw.with_suffix(".json")
            record = crash_inputs.read(metadata)
            record.update(state="replayed", **fields)
            crash_inputs.write(metadata, record)
            self.completed_replays += 1

    def request_stop(self, *, drain: bool = True) -> None:
        if not drain:
            self._abort_scan.set()
        self._stop.set()

    def stop(self, *, drain: bool = True) -> None:
        self.request_stop(drain=drain)
        if self._thread is not None:
            # Reproduction is bounded; do not close the store while its final
            # write is still in flight. Unreplayed files stay in the fuzz dirs.
            self._thread.join()
        if self.raw_dir is not None:
            from fbv3 import crash_inputs
            # Keep the stopped producer's directory in the report tree. Large
            # crash bursts must not consume the time reserved for triage by
            # copying and replaying every remaining input here.
            for source, directory in self._watch:
                if not directory.is_dir() or directory.is_symlink():
                    continue
                excluded = {Path(path).name for origin, path in self._preserved
                            if origin == source and Path(path).parent == directory.absolute()}
                if not any(item.name.startswith(CRASH_PREFIXES) and item.name not in excluded
                           for item in directory.iterdir()):
                    continue
                if not self._runtime_preserved:
                    crash_inputs.preserve_runtime(self.raw_dir, build_out=self.build_out,
                                                  binary=self.binary, image=self.image)
                    self._runtime_preserved = True
                batch = crash_inputs.defer_directory(self.raw_dir, directory, source=source,
                    harness=self.harness, binary=self.binary, excluded=excluded, prefixes=CRASH_PREFIXES)
                if batch:
                    self.store.emit("crash_batch_deferred", harness=self.harness, source=source,
                                    inputs=len(batch["entries"]), directory=str(self.raw_dir))
