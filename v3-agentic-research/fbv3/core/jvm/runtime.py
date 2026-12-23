"""One built Java harness: what it is made of, and how it is executed and measured."""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import time
import zipfile
from pathlib import Path

from fbv3.common import constants
from fbv3.common.time_limit import remaining_timeout
from fbv3.common.config import ConfigError
from fbv3.core.jvm.evidence import (
    bundle_manifest,
    contains_class,
    coverage_xml,
    digest,
    recipe_sources,
    save,
    validate_recipe,
)
from fbv3.core.jvm.launch import launcher
from fbv3.common.sandbox import docker

MANIFEST = "jvm-runtime.json"  # beside the bundle it describes
OPTIONS = "fbv3-jvm.json"  # what a recipe can say about running its classes, written by the build
OPTION_FIELDS = ("jvm_args", "runtime_env", "runtime_setup_sh", "runtime_files", "workdir_files", "native_sanitizers",
                 "source_roots", "source_excludes", "source_languages", "source_encoding")


# -- from build output to a runnable target ----------------------------------------------


def harness_dir(binary: str) -> str:
    return "harness/" + binary


def _jars(out: Path, name: str) -> list[str]:
    directory = out / name
    return sorted(f"{name}/{p.name}" for p in directory.glob("*.jar") if p.is_file()) if directory.is_dir() else []


def _packages(out: Path, names: list[str]) -> list[str]:
    """Jazzer patterns for exactly the packages the project compiled."""
    classes = set()
    for name in names:
        path = out / name
        if path.is_dir():
            classes.update(p.relative_to(path).as_posix() for p in path.rglob("*.class"))
        else:
            with zipfile.ZipFile(path) as archive:
                classes.update(n for n in archive.namelist() if n.endswith(".class"))
    classes = {re.sub(r"^META-INF/versions/\d+/", "", c) for c in classes if not c.endswith("module-info.class")}
    packages = {c.rpartition("/")[0].replace("/", ".") for c in classes}
    roots = [p for p in sorted(packages) if p and not any(p.startswith(q + ".") for q in packages if q and q != p)]
    plain = sorted(c[:-6] for c in classes if "/" not in c)
    return [p + ".**" for p in roots] + plain


def package(out: Path, *, binary: str, target_class: str, path: str, code: str, build_sh: str,
            rss_limit_mb: int, cpus: float) -> dict:
    """Write the launcher ``out/<binary>`` for one compiled harness; returns its recipe."""
    project = (["project"] if any((out / "project").rglob("*.class")) else []) + _jars(out, "project")
    if not project:
        raise ConfigError("common left no upstream classes: put compiled classes or JARs into $OUT/project")
    own = harness_dir(binary)
    if not contains_class(out / own, target_class):
        raise ConfigError(f"the link block did not compile /src/{path} into $OUT/{own}/{target_class}.class")
    if any(contains_class(out / name, target_class) for name in project):
        raise ConfigError(f"{target_class} is a harness and must not be compiled into $OUT/project")
    options = {}
    if (out / OPTIONS).is_file():
        try:
            options = json.loads((out / OPTIONS).read_text())
        except ValueError as exc:
            raise ConfigError(f"$OUT/{OPTIONS} is not JSON: {exc}") from exc
        unknown = set(options) - set(OPTION_FIELDS) if isinstance(options, dict) else {"(not an object)"}
        if unknown:
            raise ConfigError(f"$OUT/{OPTIONS} has unknown fields: {', '.join(sorted(unknown))}")
    recipe = validate_recipe({
        "build_sh": build_sh, "target_class": target_class, "harness_path": path, "harness_code": code,
        "class_path": [own, *project, *_jars(out, "lib")], "project_classes": project,
        "instrumentation_includes": _packages(out, project), "source_languages": ["java", "kotlin"], **options})
    assets = [own, *project, *_jars(out, "lib"), *recipe.get("runtime_files", []), *recipe.get("workdir_files", [])]
    missing = [name for name in assets if not (out / name).exists()]
    if missing:
        raise ConfigError("the build output lacks declared files: " + ", ".join(missing))
    if recipe.get("runtime_setup_sh"):
        setup = binary + "-setup.sh"
        (out / setup).write_text("#!/bin/bash\nset -euo pipefail\n" + recipe["runtime_setup_sh"] + "\n")
        assets.append(setup)
    target = out / binary
    target.write_text(launcher(recipe, binary, rss_limit_mb, cpus))
    target.chmod(0o755)
    save(out / f"{binary}.runtime.json", {"format": "fbv3-runtime-v1", "files": list(dict.fromkeys(assets))})
    return recipe


def keep(bundle: Path, recipe: dict, *, image: str, source_sha256: str) -> None:
    save(bundle.parent / MANIFEST, {"image": image, "recipe": recipe, "source_sha256": source_sha256,
                                    "files": bundle_manifest(bundle)})


def manifest(bundle: Path) -> dict:
    try:
        return json.loads((Path(bundle).parent / MANIFEST).read_text())
    except (OSError, ValueError) as exc:
        raise ConfigError(f"the Java build {bundle} has no runtime manifest") from exc


# -- running it -------------------------------------------------------------------------------


class JavaRuntime:
    """Runs one bundle in the pinned Jazzer image. ``campaign`` directories hold corpus, crashes and logs."""

    def __init__(self, task, bundle: Path, binary: str, source: Path, *, run_id: str, deadline=None, stopped=None):
        self.task, self.bundle, self.binary, self.source = task, Path(bundle), binary, Path(source)
        self.run_id, self.deadline, self.stopped = run_id, deadline, stopped
        self.manifest = manifest(self.bundle)
        self.recipe, self.image = self.manifest["recipe"], self.manifest["image"]
        self.identity = hashlib.sha256(json.dumps(self.manifest, sort_keys=True).encode()).hexdigest()

    @staticmethod
    def campaign(directory: Path) -> Path:
        for part in ("corpus", "crashes", "reproducers"):
            (directory / part).mkdir(parents=True, exist_ok=True)
        return directory

    @staticmethod
    def ensure_input(campaign: Path) -> None:
        """Jazzer needs one input to start from."""
        if not any((campaign / "corpus").iterdir()):
            (campaign / "corpus/empty").write_bytes(b"")
            (campaign / "corpus/ascii").write_bytes(b"{}")

    def context(self, campaign: Path) -> dict:
        """What the Java tools of a session need."""
        cfg = self.task.directed
        return {"recipe": self.recipe, "image": self.image, "binary": self.binary, "build_out": str(self.bundle),
                "campaign": str(campaign), "source": str(self.source), "runtime_sha256": self.identity,
                "runtime_files": self.manifest["files"], "memory_mb": cfg.fuzzer_memory_mb, "cpus": cfg.fuzzer_cpus}

    def container(self, argv, mounts, *, timeout, memory=None, cpus=None, workdir="/tmp", stopped=None):
        cmd = ["docker", "run", "--rm", *docker.label_args(self.run_id, "jvm"), "--user", docker.uid_gid(),
               "-e", "HOME=/tmp", "--entrypoint", argv[0], "-w", workdir, "--network", "none",
               *docker.resource_args(memory or self.task.directed.fuzzer_memory_mb,
                                     cpus or self.task.directed.fuzzer_cpus)]
        for host, guest, mode in mounts:
            cmd += docker.bind_mount(host, guest, mode)
        return docker.run_container([*cmd, self.image, *argv[1:]],
                                    timeout=remaining_timeout(timeout, self.deadline, self.stopped),
                                    stopped=stopped if stopped is not None else self.stopped)

    def execute(self, campaign: Path, args, logname: str, timeout, *, stopped=None):
        result = self.container(["/out/" + self.binary, "-use_value_profile=1", *args],
                                [(self.bundle, "/out", "ro"), (campaign, "/campaign", "rw")],
                                timeout=timeout, workdir="/campaign", stopped=stopped)
        (campaign / logname).write_bytes(result.stdout + result.stderr)
        return result

    def _limits(self) -> list[str]:
        return [f"-timeout={constants.PER_INPUT_TIMEOUT_S}", f"-rss_limit_mb={self.task.directed.rss_limit_mb}"]

    def fuzz(self, campaign: Path, duration: int, *, max_crashes: int, stopped=None, **callbacks):
        from fbv3.core.jvm.fuzzing import run
        self.ensure_input(campaign)
        args = [f"--keep_going={max_crashes}", "--reproducer_path=/campaign/reproducers", "-reload=1", *self._limits(),
                "-artifact_prefix=/campaign/crashes/", "-print_final_stats=1", "/campaign/corpus"]
        return run(campaign, lambda args, name, timeout, stop: self.execute(campaign, args, name, timeout, stopped=stop),
                   args, duration=duration,
                   max_crashes=max_crashes, stopped=stopped if stopped is not None else self.stopped, **callbacks)

    def coverage(self, campaign: Path, label: str) -> dict:
        """Replay the corpus with JaCoCo and count what it executed in the project's own source."""
        from fbv3.core.jvm import coverage_report, coverage_tool
        from fbv3.core.jvm.coverage_recovery import exclude_fatal_input
        from fbv3.core.jvm.detectors import observe
        self.ensure_input(campaign)
        excluded, corpus = [], "/campaign/corpus"
        for attempt in range(33):
            logname = label + (f"-retry-{attempt}" if attempt else "") + ".log"
            (campaign / (label + ".exec")).unlink(missing_ok=True)
            result = self.execute(campaign, [f"--coverage_dump=/campaign/{label}.exec", "--keep_going=0", "-runs=0",
                                             *self._limits(), "--reproducer_path=/campaign/reproducers",
                                             "-artifact_prefix=/campaign/crashes/", corpus], logname, 180)
            if not result.returncode and (campaign / (label + ".exec")).is_file():
                break
            output = (result.stdout + result.stderr).decode(errors="replace")
            corpus = exclude_fatal_input(campaign, label, output, self.recipe, excluded, logname) if attempt < 32 else None
            if not corpus:
                raise RuntimeError("Jazzer coverage replay failed: " + output[-2000:])
        end = time.monotonic() + 120

        def report(args, mounts=()):
            return self.container(args, [(self.bundle, "/out", "ro"), (campaign, "/campaign", "rw"), *mounts],
                                  timeout=max(1, end - time.monotonic()))
        result = coverage_tool.execute({"image": self.image, "source": str(self.source), "recipe": self.recipe},
                                       report, self.bundle, campaign, "/campaign", label, end)
        (campaign / (label + "-jacoco.log")).write_bytes(result.stdout + result.stderr)
        if reason := coverage_report.error(result):
            raise RuntimeError("JaCoCo report failed:\n" + reason)
        value = coverage_xml(campaign / (label + ".xml"), self.source, sources=recipe_sources(self.source, self.recipe))
        value["detectors"] = observe((campaign / logname).read_bytes(), image=self.image, runtime_sha256=self.identity)
        if selected := coverage_report.selection(campaign / (label + "-classfiles.tsv")):
            value["classfile_selection"] = selected
        if excluded:
            value["excluded_fatal_inputs"] = excluded
        save(campaign / (label + ".json"), value)
        return value


def counts(measured: dict) -> dict:
    """JaCoCo counters under the names every language uses."""
    c = measured["counters"]
    return {f"{ours}_{kind}": c[theirs][kind] for ours, theirs in
            (("lines", "LINE"), ("branches", "BRANCH"), ("functions", "METHOD")) for kind in ("covered", "total")}


def executed(measured: dict, entry: str) -> bool:
    """Was this entry run? An abstract or interface method counts through what implements it."""
    name, _, descriptor = entry.partition("(")
    rows = [m for m in measured["methods"] if m["name"] == entry or (not descriptor and m["name"].partition("(")[0] == name)]
    if not rows:
        ending = "." + name.rpartition(".")[2]
        rows = [m for m in measured["methods"] if m["name"].partition("(")[0].endswith(ending)
                and (not descriptor or m["name"].partition("(")[2] == descriptor)]
    return any(m["covered"] for m in rows)


def import_inputs(directory: Path, campaign: Path) -> int:
    """Copy every regular file below ``directory`` into the campaign corpus, by content."""
    added = 0
    for path in sorted(directory.rglob("*")) if directory.is_dir() else ():
        if path.is_file() and not path.is_symlink():
            target = campaign / "corpus" / digest(path)
            if not target.exists():
                shutil.copyfile(path, target)
                added += 1
    return added
