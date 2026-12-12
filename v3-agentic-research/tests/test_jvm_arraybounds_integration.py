"""Keep a blind Lucene discovery reproducible without the fuzzing adapter."""
import json
import os
from pathlib import Path

import pytest

from fbv3.jvm.evidence import FAULT_V4, bundle_manifest, digest, save
from fbv3.sandbox import docker
from fbv3.triage import same_fault

pytestmark = pytest.mark.docker
INPUT = "5721ba89bbc1f2309442c97bb7afd66c04c0efd267ede72df25a10447f0a0530"


def test_real_lucene_empty_repetition_matches_ordinary_java(tmp_path):
    selected = os.environ.get("FBV3_TEST_JVM_ARRAYBOUNDS_RUN")
    if not selected:
        pytest.skip("set the original Lucene/Qwen v4 run")
    root = Path(selected).resolve()
    source = json.loads((root / "results/source.json").read_text())
    assert source["source_commit"] == "eb7f67efc598ae69cdc795b97bcd04dfe2ff5128"
    assert not source["source_dirty"]
    runtime = json.loads((root / "results/jvm/jvm-runtime.json").read_text())
    build = root / "results/jvm/runtime"
    assert bundle_manifest(build) == runtime["files"]
    rows = json.loads((root / "shared/fuzz/jvm/1/findings.json").read_text())
    row = next(value for value in rows if value["input_sha256"] == INPUT)
    assert row["stable_replay"] and len(row["replays"]) >= 3
    assert digest(root / row["input"]) == INPUT
    observed = row["fault"]
    assert observed["class"] == "java.lang.ArrayIndexOutOfBoundsException"
    expected = {"crash_class": observed["class"], "top_frames": observed["frames"],
                "jvm_fault_format": FAULT_V4}
    (tmp_path / "original").write_bytes((root / row["input"]).read_bytes())
    (tmp_path / "minimal").write_bytes(b"#{2}")
    (tmp_path / "negative").write_bytes(b"#{0}")
    (tmp_path / "App.java").write_text('''import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import org.apache.lucene.util.automaton.*;
public class App {
 public static void main(String[] args) throws Exception {
  String value = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
  int split = value.indexOf((char)0);
  String pattern = split < 0 ? value : value.substring(0, split);
  String subject = split < 0 ? "" : value.substring(split + 1);
  Automaton automaton = new RegExp(pattern).toAutomaton();
  if (!automaton.isDeterministic()) throw new AssertionError("API precondition");
  System.out.println(new CharacterRunAutomaton(automaton).run(subject));
 }
}''')

    def invoke(argv, name):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(2048, 1, 128), "--user", docker.uid_gid(), "-w", "/control",
            *docker.bind_mount(build, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=60)
        log = tmp_path / (name + ".log")
        log.write_bytes(result.stdout + result.stderr)
        return result.returncode, log.read_text(errors="replace"), digest(log)

    assert invoke(["javac", "-cp", "/out/project/lucene-core.jar", "-d", "/control", "/control/App.java"],
                  "compile")[0] == 0
    checks = []
    for case in ("original", "minimal", "negative"):
        for engine, command in (("jazzer", ["/out/fbv3-jvm", "--keep_going=1", "-runs=1"]),
                ("ordinary", ["java", "-Xmx512m", "-cp", "/out/project/lucene-core.jar:/control", "App"])):
            code, text, checksum = invoke([*command, "/control/" + case], case + "-" + engine)
            if case == "negative":
                assert code == 0, text[-3000:]
            else:
                assert code == (77 if engine == "jazzer" else 1), text[-3000:]
                assert same_fault(expected, text, code), text[-3000:]
            checks.append({"case": case, "engine": engine, "exit_code": code, "log_sha256": checksum})
    assert bundle_manifest(build) == runtime["files"] and digest(root / row["input"]) == INPUT
    save(tmp_path / "control.json", {"source": source, "image": runtime["image"],
        "original_input_sha256": INPUT, "minimal_pattern": "#{2}", "fault": observed, "checks": checks})
