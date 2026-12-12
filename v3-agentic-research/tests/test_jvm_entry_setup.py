import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from fbv3.config import ConfigError, Target
from fbv3.jvm.entry_setup import assess, requirements, validate

ENTRY = "org.yaml.snakeyaml.Yaml.load(Ljava/lang/String;)Ljava/lang/Object;"
RECEIVER = "org.yaml.snakeyaml.Yaml.<init>()V"


def test_entry_setup_retains_source_selected_receiver_and_exact_overload(tmp_path):
    (tmp_path / "Api.java").write_text("public class Api { public Api() {} public void read() {} }\n")
    value = validate({"kind": "default", "receiver_call": "Api.<init>()V", "description": "public default constructor",
                      "citations": ["Api.java:1"]}, tmp_path)
    selected = requirements({"candidates": [{"function": "Api.read", "jvm_entry_setup": value}]},
                            [Target(function="Api.read()V")])
    assert selected[0]["entry"] == "Api.read()V"
    for origins, expected in ((["Api.<init>()V"], "matched"), (["Api.<init>(I)V"], "mismatch"),
            (["Api.<init>()V", "Api.<init>(I)V"], "unknown"), (["?"], "unknown"), ([], "unknown")):
        calls = [{"entry": "Api.read()V", "receiver_call": origin} for origin in origins]
        assert assess(selected, calls)[0]["status"] == expected
    with pytest.raises(ValueError, match="descriptor"):
        validate({**value, "receiver_call": "Api.<init>"}, tmp_path)
    with pytest.raises(ValueError, match="reference"):
        validate({**value, "receiver_call": "Api.reset()V"}, tmp_path)
    assert validate({**value, "receiver_call": "Api.create()LApi;"}, tmp_path)["receiver_call"] == "Api.create()LApi;"


def test_entry_setup_keeps_each_requested_overload_separate():
    setup = {"kind": "static", "receiver_call": "", "description": "static entry", "citations": ["Api.java:1"]}
    targets = [Target(function="p.Api.read()V"), Target(function="p.Api.read(I)V")]
    rows = requirements({"candidates": [{"function": "p.Api.read", "jvm_entry_setup": setup}]}, targets)
    assert [row["entry"] for row in rows] == [target.function for target in targets]
    exact = requirements({"candidates": [{"function": "p.Api.read(I)V", "jvm_entry_setup": setup}]}, targets)
    assert [row["entry"] for row in exact] == ["p.Api.read(I)V"]
    assert assess(exact, [{"entry": "p.Api.read(I)V", "receiver_call": "static"}])[0]["status"] == "matched"


def test_source_analysis_accepts_the_actual_requested_jvm_descriptor(tmp_path):
    from fbv3.program_analysis import validate as validate_analysis
    (tmp_path / "Api.java").write_text("package p; public class Api { public static void read(String value) {} }\n")
    citation = ["Api.java:1"]
    candidate = {"function": "p.Api.read(Ljava/lang/String;)V", "description": "Read text", "input": "text",
        "call_path": "read", "prerequisites": "none", "selection_reason": "public entry", "citations": citation,
        "public_contract": {"description": "Public static API", "citations": citation},
        "jvm_entry_setup": {"kind": "static", "description": "static entry", "citations": citation}}
    value = {"overview": "Text API", "build_notes": "javac", "existing_fuzzers": [],
        "components": [{"name": "API", "responsibility": "read", "citations": citation}],
        "input_surfaces": [{"name": "read", "input": "text", "trust_boundary": "caller", "citations": citation}],
        "candidates": [candidate]}
    checked = validate_analysis(value, tmp_path, 1, language="jvm", require_public_contract=True,
                                require_jvm_entry_setup=True)
    assert checked["candidates"][0]["function"] == candidate["function"]
    assert checked["candidates"][0]["jvm_entry_setup"]["receiver_call"] == ""
    candidate["function"] += "invented"
    with pytest.raises(ValueError, match="source symbol"):
        validate_analysis(value, tmp_path, 1, language="jvm")


def test_public_constructor_entry_requires_exact_void_descriptor_and_source(tmp_path):
    from fbv3.program_analysis import validate as validate_analysis
    (tmp_path / "Api.java").write_text("package p; public class Api { public Api(String value) {} }\n")
    citation = ["Api.java:1"]
    entry = "p.Api.<init>(Ljava/lang/String;)V"
    setup = {"kind": "constructor", "receiver_call": entry, "description": "Public input constructor", "citations": citation}
    candidate = {"function": entry, "description": "Parse text", "input": "text", "call_path": entry,
        "prerequisites": "none", "selection_reason": "public constructor", "citations": citation,
        "public_contract": {"description": "Public constructor", "citations": citation}, "jvm_entry_setup": setup}
    value = {"overview": "Text API", "build_notes": "javac", "existing_fuzzers": [],
        "components": [{"name": "API", "responsibility": "parse", "citations": citation}],
        "input_surfaces": [{"name": "constructor", "input": "text", "trust_boundary": "caller", "citations": citation}],
        "candidates": [candidate]}
    assert validate_analysis(value, tmp_path, 1, language="jvm", require_jvm_entry_setup=True)["candidates"][0]["function"] == entry
    candidate["function"] = entry[:-1] + "Lp/Api;"
    with pytest.raises(ValueError, match="source symbol"):
        validate_analysis(value, tmp_path, 1, language="jvm")
    candidate["function"] = entry
    candidate["jvm_entry_setup"] = {**setup, "receiver_call": "p.Api.<init>()V"}
    with pytest.raises(ValueError, match="exact constructor"):
        validate_analysis(value, tmp_path, 1, language="jvm")


def test_entry_review_must_explicitly_compare_the_actual_receiver(tmp_path, monkeypatch):
    from fbv3.tools import server
    src, out = tmp_path / "src", tmp_path / "out"
    src.mkdir()
    out.mkdir()
    (src / "Api.java").write_text("public class Api {}\n")
    monkeypatch.setattr(server, "CTX", {"require_jvm_entry_setup_review": True})
    monkeypatch.setattr(server, "_ws_root", lambda: tmp_path)
    monkeypatch.setattr(server, "_out", lambda: out)
    review = server.submit_jvm_review.__wrapped__
    assert not review(True, "Public API", ["Api.java:1"])["ok"]
    assert not (out / "jvm-review.json").exists()
    assert review(True, "Actual receiver uses the selected constructor", ["Api.java:1"], True)["ok"]
    assert json.loads((out / "jvm-review.json").read_text())["entry_setup_preserved"] is True


@pytest.mark.docker
def test_real_snakeyaml_hardened_receiver_cannot_replace_default_entry(tmp_path):
    from fbv3.jvm.runner import Campaign
    from fbv3.sandbox import docker
    locations = [os.environ.get(key) for key in ("FBV3_TEST_JVM_ENTRY_DEFAULT_RUN", "FBV3_TEST_JVM_ENTRY_SAFE_RUN")]
    if not all(locations):
        pytest.skip("set the actual default and SafeConstructor SnakeYAML runs")
    results = {}
    for label, location in zip(("default", "safe"), locations):
        prior = Path(location).resolve()
        metadata = json.loads((prior / "results/source.json").read_text())
        assert metadata["source_commit"] == "7f5106920d7754ecab734725ba577083e55c7204" and not metadata["source_dirty"]
        runtime = json.loads((prior / "lg/jvm/jvm-runtime.json").read_text())
        build = tmp_path / label
        shutil.copytree(prior / "lg/jvm/out/address", build / "out")
        shutil.copytree(prior / "lg/jvm/harness", build / "harness")
        subject = Campaign.__new__(Campaign)
        subject.image = runtime["image"]
        subject.task = SimpleNamespace(targets=[Target(function=ENTRY)],
                                       integrate=SimpleNamespace(build_memory_mb=1024, build_cpus=1))
        subject.analysis = {"candidates": [{"function": "org.yaml.snakeyaml.Yaml.load", "jvm_entry_setup": {
            "kind": "default", "receiver_call": RECEIVER, "description": "documented default constructor",
            "citations": ["snakeyaml/src/main/java/org/yaml/snakeyaml/Yaml.java:63-65"]}}]}
        def container(args, mounts, *, timeout, memory, cpus):
            return docker.run_container(["docker", "run", "--rm", "--network", "none", "--user", docker.uid_gid(),
                "-e", "HOME=/tmp", "--entrypoint", args[0], *docker.resource_args(memory, cpus, 128),
                *(value for host, guest, mode in mounts for value in docker.bind_mount(host, guest, mode)),
                runtime["image"], *args[1:]], timeout=timeout)
        subject.container = container
        if label == "safe":
            with pytest.raises(ConfigError, match="receiver configuration"):
                subject.check_entry_setup(runtime["recipe"], build)
        else:
            subject.check_entry_setup(runtime["recipe"], build)
        value = json.loads((build / "entry-setup.json").read_text())
        assert value["checks"][0]["status"] == ("matched" if label == "default" else "mismatch")
        results[label] = value
    (tmp_path / "result.json").write_text(json.dumps(results, indent=2) + "\n")


@pytest.mark.docker
def test_real_snakeyaml_unused_lambda_cannot_authenticate_factory_return(tmp_path):
    from fbv3.jvm import entry_setup
    from fbv3.jvm.java_tools import command
    from fbv3.jvm.launch import resolve_analysis_class_path
    from fbv3.sandbox import docker
    location = os.environ.get("FBV3_TEST_JVM_ENTRY_SAFE_RUN")
    if not location:
        pytest.skip("set the actual SafeConstructor SnakeYAML run")
    prior = Path(location).resolve()
    metadata = json.loads((prior / "results/source.json").read_text())
    assert metadata["source_commit"] == "7f5106920d7754ecab734725ba577083e55c7204" and not metadata["source_dirty"]
    runtime = json.loads((prior / "lg/jvm/jvm-runtime.json").read_text())
    out = prior / "lg/jvm/out/address"
    cp = ":".join("/out/" + name for name in resolve_analysis_class_path(runtime["recipe"], out))
    (tmp_path / "Fbv3EntrySetup.java").write_text(entry_setup.SOURCE)
    (tmp_path / "entries.txt").write_text(ENTRY + "\n")
    (tmp_path / "EntrySetupControl.java").write_text('''import org.yaml.snakeyaml.*;
import org.yaml.snakeyaml.constructor.SafeConstructor;
public final class EntrySetupControl {
 private static Yaml restricted() {
  java.util.function.Supplier<Yaml> unused=()->{return new Yaml();};
  return new Yaml(new SafeConstructor(new LoaderOptions()));
 }
 public static Object parse(String input) {return restricted().load(input);}
}''')
    def invoke(argv):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none", "--user", docker.uid_gid(),
            "--entrypoint", argv[0], *docker.resource_args(1024, 1, 128),
            *docker.bind_mount(out, "/out", "ro"), *docker.bind_mount(tmp_path, "/control"),
            runtime["image"], *argv[1:]], timeout=60)
        assert result.returncode == 0, result.stderr.decode(errors="replace")[-2000:]
        return result
    invoke(command(["-g", "-classpath", cp, "-d", "/control/classes", "/control/EntrySetupControl.java"], tool="javac"))
    result = invoke(command(["/control/Fbv3EntrySetup.java", "/control/entries.txt", cp + ":/control/classes",
                             "UTF-8", "/control/EntrySetupControl.java"]))
    calls = entry_setup.inventory(result.stdout.decode())
    assert RECEIVER not in {row["receiver_call"] for row in calls}
    assert entry_setup.assess([{"entry": ENTRY, "receiver_call": RECEIVER}], calls)[0]["status"] == "mismatch"


@pytest.mark.docker
def test_real_lucene_public_constructor_is_selected_and_measured(tmp_path):
    import hashlib
    from fbv3.jvm.evidence import bundle_manifest, save
    from fbv3.jvm.probe import execute as execute_probe
    from fbv3.jvm.runner import Campaign
    from fbv3.program_analysis import validate as validate_analysis
    from fbv3.sandbox import docker
    location = os.environ.get("FBV3_TEST_JVM_ENTRY_LUCENE_RUN")
    if not location:
        pytest.skip("set the retained unchanged Lucene run")
    prior = Path(location).resolve()
    metadata = json.loads((prior / "results/source.json").read_text())
    assert metadata["source_commit"] == "eb7f67efc598ae69cdc795b97bcd04dfe2ff5128" and not metadata["source_dirty"]
    runtime = json.loads((prior / "lg/jvm/jvm-runtime.json").read_text())
    entry = "org.apache.lucene.util.automaton.RegExp.<init>(Ljava/lang/String;)V"
    citation = ["lucene/core/src/java/org/apache/lucene/util/automaton/RegExp.java:502-511"]
    setup = {"kind": "constructor", "receiver_call": entry, "description": "Public regular-expression parser constructor", "citations": citation}
    candidate = {"function": entry, "description": "Parse regular expressions", "input": "text", "call_path": entry,
        "prerequisites": "none", "selection_reason": "public parser", "citations": citation,
        "public_contract": {"description": "Public constructor", "citations": citation}, "jvm_entry_setup": setup}
    analysis = validate_analysis({"overview": "Lucene automata", "build_notes": "retained unchanged build", "existing_fuzzers": [],
        "components": [{"name": "automaton", "responsibility": "parse", "citations": citation}],
        "input_surfaces": [{"name": "RegExp", "input": "text", "trust_boundary": "caller", "citations": citation}],
        "candidates": [candidate]}, prior / "source", 1, language="jvm", require_public_contract=True, require_jvm_entry_setup=True)
    build = tmp_path / "build"
    shutil.copytree(prior / "lg/jvm/out/address", build / "out")
    shutil.copytree(prior / "lg/jvm/harness", build / "harness")
    subject = Campaign.__new__(Campaign)
    subject.image, subject.analysis = runtime["image"], analysis
    subject.task = SimpleNamespace(targets=[Target(function=entry)],
                                   integrate=SimpleNamespace(build_memory_mb=1024, build_cpus=1))
    def container(args, mounts, *, timeout, memory, cpus):
        return docker.run_container(["docker", "run", "--rm", "--network", "none", "--user", docker.uid_gid(),
            "-e", "HOME=/tmp", "--entrypoint", args[0], *docker.resource_args(memory, cpus, 128),
            *(value for host, guest, mode in mounts for value in docker.bind_mount(host, guest, mode)),
            runtime["image"], *args[1:]], timeout=timeout)
    subject.container = container
    path = build / "harness" / runtime["recipe"]["harness_path"]
    original = path.read_text()
    checks = {}
    for label, replacement in (("selected", "new RegExp(pattern)"), ("wrong-overload", "new RegExp(pattern, RegExp.ALL)"),
                               ("constructor-reference", "((java.util.function.Function<String,RegExp>)RegExp::new).apply(pattern)")):
        path.write_text(original.replace("new RegExp(pattern)", replacement))
        if label == "wrong-overload":
            with pytest.raises(ConfigError, match="receiver configuration"):
                subject.check_entry_setup(runtime["recipe"], build)
        else:
            subject.check_entry_setup(runtime["recipe"], build)
        checks[label] = json.loads((build / "entry-setup.json").read_text())["checks"]
        assert checks[label][0]["status"] == ("mismatch" if label == "wrong-overload" else "matched")
    campaign = tmp_path / "shared/fuzz/jvm/1"
    for part in ("corpus", "crashes"):
        (campaign / part).mkdir(parents=True)
    seed = tmp_path / "input"
    seed.write_bytes(b"(ab|cd)+[0-9]?\0ab42")
    cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_files": runtime["files"],
        "build_out": str(prior / "lg/jvm/out/address"), "source": str(prior / "source"), "campaign": str(campaign),
        "memory_mb": 2048, "cpus": 1, "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()}
    observed = execute_probe({"ws_root": str(tmp_path / "shared"), "jvm": cfg}, seed, 120)
    assert observed["fault"] is None and entry in observed["coverage"]["covered_methods"]
    assert bundle_manifest(prior / "lg/jvm/out/address") == runtime["files"]
    save(tmp_path / "result.json", {"source": metadata, "entry": entry, "analysis": analysis, "checks": checks,
                                   "probe": observed})


@pytest.mark.docker
def test_real_ant_inner_constructor_matches_target_jvm_descriptor(tmp_path):
    import hashlib
    from fbv3.jvm import class_info, entry_setup
    from fbv3.jvm.evidence import bundle_manifest, save
    from fbv3.jvm.java_tools import command
    from fbv3.sandbox import docker
    location = os.environ.get("FBV3_TEST_JVM_ENTRY_ANT_RUN")
    if not location:
        pytest.skip("set a completed unchanged Apache Ant run")
    root = Path(location).resolve()
    metadata = json.loads((root / "results/source.json").read_text())
    assert metadata["source_commit"] == "92fe5ca29625d30b98704806d6379fe9acb001e3" and not metadata["source_dirty"]
    runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
    build = root / "lg/jvm/out/address"
    owner = "org.apache.tools.ant.types.Path$PathElement"
    constructor = owner + ".<init>(Lorg/apache/tools/ant/types/Path;)V"
    method = owner + ".setPath(Ljava/lang/String;)V"
    cfg = {"recipe": runtime["recipe"], "image": runtime["image"], "runtime_files": runtime["files"],
        "build_out": str(build), "campaign": str(tmp_path / "shared/campaign"), "memory_mb": 1024, "cpus": 1,
        "runtime_sha256": hashlib.sha256(json.dumps(runtime, sort_keys=True).encode()).hexdigest()}
    info = class_info.execute({"ws_root": str(tmp_path / "shared"), "jvm": cfg}, owner, 90)
    actual = {row["owner"] + "." + row["name"] + row["descriptor"] for row in info["members"] if row["kind"] == "constructor"}
    assert info["ok"] and actual == {constructor}
    (tmp_path / "Fbv3EntrySetup.java").write_text(entry_setup.SOURCE)
    (tmp_path / "entries.txt").write_text(constructor + "\n" + method + "\n")
    (tmp_path / "Control.java").write_text('''import org.apache.tools.ant.types.Path;
public class Control {
 public static void main(String[] args) {
  Path parent=new Path(null);
  Path.PathElement element=parent.new PathElement();
  element.setPath(args[0]);
  System.out.println(element.getParts().length);
 }
}''')
    def invoke(args):
        result = docker.run_container(["docker", "run", "--rm", "--network", "none", "--user", docker.uid_gid(),
            "--entrypoint", args[0], *docker.resource_args(1024, 1, 128), *docker.bind_mount(build, "/out", "ro"),
            *docker.bind_mount(tmp_path, "/control"), runtime["image"], *args[1:]], timeout=60)
        assert result.returncode == 0, result.stderr.decode(errors="replace")[-2000:]
        return result
    invoke(["javac", "-g", "-cp", "/out/project/ant.jar", "-d", "/control/classes", "/control/Control.java"])
    ordinary = invoke(["java", "-cp", "/out/project/ant.jar:/control/classes", "Control", "/tmp/input"])
    assert ordinary.stdout.strip() == b"1"
    receipt = invoke(command(["/control/Fbv3EntrySetup.java", "/control/entries.txt", "/out/project/ant.jar:/control/classes",
                              "UTF-8", "/control/Control.java"]))
    calls = entry_setup.inventory(receipt.stdout.decode())
    checks = entry_setup.assess([{"entry": constructor, "kind": "constructor", "receiver_call": constructor},
                                {"entry": method, "kind": "default", "receiver_call": constructor}], calls)
    assert all(check["status"] == "matched" for check in checks)
    assert bundle_manifest(build) == runtime["files"]
    save(tmp_path / "result.json", {"source": metadata, "runtime_sha256": cfg["runtime_sha256"],
        "class_inspection": info, "checks": checks, "ordinary_output": ordinary.stdout.decode()})
