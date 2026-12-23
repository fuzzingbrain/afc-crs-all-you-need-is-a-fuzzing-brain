"""One small project per language with a real memory bug, and model sessions answered by a script."""

import json
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from fbv3.common.config import Task
from fbv3.harness.build.environment import CLANG_IMAGE
from fbv3.harness.build.jvm.toolchain import IMAGE as JAZZER_IMAGE
from fbv3.agent.session import SessionResult

def fixed(settings: dict) -> dict:
    """Set the constants named in ``settings`` (in lower case) for this test; the rest are settings of a stage."""
    from fbv3.common import constants
    rest = {}
    for name, value in settings.items():
        if hasattr(constants, name.upper()):
            setattr(constants, name.upper(), value)
        else:
            rest[name] = value
    return rest


C_LIBRARY = """#include <stddef.h>
#include <stdlib.h>
#include <string.h>
int deep_parse(const unsigned char *p, size_t n) {
    char *copy = calloc(1, 4);
    int sum = 0;
    if (n > 4 && p[0] == 'B') memcpy(copy, p, n);
    for (size_t i = 0; i < n; i++) { if (p[i] == '{') sum++; else if (p[i] == '}') sum--; }
    sum += copy[n & 3];
    free(copy);
    return sum;
}
int wide_parse(const unsigned char *p, size_t n) {
    int sum = 0;
    for (size_t i = 0; i < n; i++) { if (p[i] == 'a') sum++; else if (p[i] == 'b') sum += 2; }
    return sum;
}
"""
JAVA_LIBRARY = """package lib;
public final class Parser {
    public static int deepParse(byte[] p) {
        int sum = 0;
        byte[] copy = new byte[4];
        if (p.length > 4 && p[0] == 'B') { for (int i = 0; i < p.length; i++) copy[i] = p[i]; }
        for (byte b : p) { if (b == '{') sum++; else if (b == '}') sum--; }
        return sum;
    }
    public static int wideParse(byte[] p) {
        int sum = 0;
        for (byte b : p) { if (b == 'a') sum++; else if (b == 'b') sum += 2; }
        return sum;
    }
}
"""


def c_harness(call, least=0, broken=""):
    return (f"#include <stddef.h>\n#include <stdint.h>\nint {call}(const unsigned char *, size_t);\n"
            "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
            f"    if (size < {least}) return 0;\n    {broken}{call}(data, size);\n    return 0;\n}}\n")


def java_harness(name, call, least=0, broken=""):
    return (f"public class Fuzz_{name} {{\n    public static void fuzzerTestOneInput(byte[] data) {{\n"
            f"        if (data.length < {least}) return;\n        {broken}lib.Parser.{call}(data);\n    }}\n}}\n")


def c_parts(name, least=0, broken=""):
    """The same harness in two files; a compile error lies in the second."""
    part = f"fbv3_{name}_part_limits.h"
    code = c_harness(f"{name}_parse").replace("#include <stdint.h>\n", f'#include <stdint.h>\n#include "{part}"\n')
    return {"code": code.replace("size < 0", "too_short(size)"), "parts": {
        part: f"#include <stddef.h>\nstatic int too_short(size_t n) {{ {broken}return n < {least}; }}\n"}, "notes": ""}


def java_parts(name, least=0, broken=""):
    part = f"Fuzz_{name}_part_Limits"
    code = java_harness(name, f"{name}Parse").replace("data.length < 0", f"{part}.tooShort(data)")
    return {"code": code, "parts": {
        part + ".java": f"final class {part} {{\n    static boolean tooShort(byte[] d) {{ {broken}return d.length < {least}; }}\n}}\n"},
        "notes": ""}


UNREACHABLE = 1 << 30
LANGUAGES = {
    "c": SimpleNamespace(
        image=CLANG_IMAGE, base="clang", source={"parser.c": C_LIBRARY},
        entries={"deep": "deep_parse", "wide": "wide_parse"}, crash="heap-buffer-overflow",
        code=lambda name, **kw: c_harness(f"{name}_parse", **kw), parts=c_parts,
        recipe={"install": "touch /fbv3-installed", "common": "$CC $CFLAGS -c /src/parser.c -o $WORK/parser.o", "links": {
            n: f"$CC $CFLAGS -c /src/fbv3_{n}.c -o $WORK/{n}.o && "
               f"$CXX $CXXFLAGS $WORK/{n}.o $WORK/parser.o $LIB_FUZZING_ENGINE -o $OUT/fuzz_{n}" for n in ("deep", "wide")}},
        builds={"address", "undefined", "coverage"}),
    "jvm": SimpleNamespace(
        image=os.environ.get("FBV3_TEST_JVM_IMAGE", JAZZER_IMAGE), base="jdk21", source={"src/lib/Parser.java": JAVA_LIBRARY},
        entries={"deep": "lib.Parser.deepParse", "wide": "lib.Parser.wideParse"}, crash="ArrayIndexOutOfBoundsException",
        code=lambda name, **kw: java_harness(name, f"{name}Parse", **kw), parts=java_parts,
        recipe={"install": "touch /fbv3-installed", "common": "mkdir -p $OUT/project && javac -g -d $OUT/project /src/src/lib/Parser.java", "links": {
            n: f"mkdir -p $OUT/harness/fuzz_{n} && javac -g -cp $OUT/project:$JAZZER_HOME/jazzer_standalone.jar "
               f"-d $OUT/harness/fuzz_{n} /src/Fuzz_{n}*.java" for n in ("deep", "wide")}},
        builds={"address", "coverage"}),
}


class ScriptedPool:
    """Answers each session the way a model would, through the files the submit tools leave."""

    def __init__(self, language, root):
        self.language, self.root = language, root
        self.stopped, self.deadline = threading.Event(), time.monotonic() + 600
        self.sessions, self.lock = [], threading.Lock()

    def run(self, role, *, task, subject, ctx, conversation=None, **_):
        kind = ctx.get("submission_role") or role
        with self.lock:
            number = len(self.sessions)
            self.sessions.append((kind, subject, task, bool(conversation and conversation.started)))
        out = self.root / "sessions" / str(number) / "out"
        out.mkdir(parents=True)
        if hasattr(self, kind):  # the others, such as those of the triage, hand in nothing
            saved, value = getattr(self, kind)(subject, ctx, out)
            (out / saved).write_text(json.dumps(value))
        if conversation is not None and not conversation.started:
            conversation.backend, conversation.history_id = "local", str(number)
        return SessionResult(str(number), role, "local", "completed", session_dir=str(out.parent))

    def tasks(self, kind, name):
        return [(task, continued) for k, s, task, continued in self.sessions if (k, s) == (kind, name)]

    def researcher(self, name, ctx, out):
        return "api_report.json", {}

    def harness_writer(self, name, ctx, out):
        written = len(self.tasks("harness_writer", name))
        if name == "deep":
            faults = {1: {"broken": "undeclared_name = 1; "}, 2: {"least": UNREACHABLE}}
            return "harness_code.json", self.language.parts(name, **faults.get(written, {}))
        return "harness_code.json", {"code": self.language.code(name), "parts": {}, "notes": ""}

    def builder_base(self, name, ctx, out):
        assert self.language.base in ctx["bases"]
        return "recipe.json", {"base": self.language.base, "reason": "the project asks for it"}

    def builder(self, name, ctx, out):
        links = {n: self.language.recipe["links"][n] for n in ctx["batch_harnesses"]}
        return "recipe.json", {"install": self.language.recipe["install"], "common": self.language.recipe["common"], "links": links}

    def harness_tester(self, name, ctx, out):
        seeds = Path(ctx["seed_corpus"])
        for value in (b"{}ab", b"x{", b"ba}"):
            (seeds / str(len(list(seeds.iterdir())))).write_bytes(value)
        crashing = out / "crashing"
        crashing.mkdir()
        if name == "deep":
            (crashing / "one.bin").write_bytes(b"Bcdefghijk")
        return "point_tests.json", {"harness_fault": False, "tests": [
            {"item": "P1.6", "input": "", "result": "passed", "observation": "short input is ignored"}]}

    def harness_adversarial_probing_review(self, name, ctx, out):
        decision = "change" if ctx["submission_gaps"] else "submit"
        return "adversarial_probing_decision.json", {"decision": decision, "reason": "the length check blocks every input"}


def make_task(name, source, names, **changes):
    """The task for ``names`` of the project, written to ``source``."""
    language = LANGUAGES[name]
    for path, text in language.source.items():
        (source / path).parent.mkdir(parents=True, exist_ok=True)
        (source / path).write_text(text)
    value = {
        "name": "flow", "project": "parser", "language": name, "backend": "claude,codex", "source_dir": str(source), "stages": ["harness"],
        "lgs": [{"name": n, "entry_functions": [language.entries[n]]} for n in names],
        "harness": {"smoke_seconds": 5, "build_memory_mb": 1024, "build_cpus": 1,
                    "sanitizers": ["address", "undefined"] if name == "c" else ["address"]},
        "directed": {"fuzzer_memory_mb": 1024, "fuzzer_cpus": 1, "rss_limit_mb": 512}}
    for key, change in changes.items():
        value[key] = {**value[key], **change} if isinstance(change, dict) else change
    for stage in ("harness", "directed"):
        value[stage] = fixed(value[stage])
    return Task.from_dict(value)
