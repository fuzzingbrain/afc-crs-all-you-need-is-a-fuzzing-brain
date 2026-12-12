import base64
import json
import os
from pathlib import Path

import pytest

from fbv3.config import ConfigError, JvmConfig
from fbv3.jvm import exception_contracts as contracts
from fbv3.jvm.contracts import validate_filters


def test_requests_bound_paths_and_inventory_proofs(tmp_path):
    source = tmp_path / "src" / "Public.java"
    source.parent.mkdir()
    source.write_text("public class Public {\n/** @throws ParseException bad input */\n"
                      "public void parse() throws ParseException {}\n}\n")
    recipe = {"expected_exceptions": [{"exception": "p.ParseException", "reason": "invalid input",
        "citations": ["project/src/Public.java:2-3"]}]}
    requested = contracts.requests(recipe, tmp_path, "project")
    assert [base64.b64decode(value).decode() for value in requested.strip().split("\t")] == ["src/Public.java", "ParseException"]
    enc = lambda text: base64.b64encode(text.encode()).decode()
    records = contracts.inventory(f"C\t{enc('src/Public.java')}\t{enc('ParseException')}\t2\t2\tjavadoc_throws\n")
    result = validate_filters(recipe, [{"line": 7, "exception": "ParseException"}], tmp_path,
                              "project", public_inventory=records)
    assert result[0]["contract"]["evidence"][0]["kind"] == "javadoc_throws"
    assert not contracts.matching(records, "src/Public.java:20", "ParseException")
    with pytest.raises(ConfigError, match="invalid javac"):
        contracts.inventory(f"C\t{enc('src/Public.java')}\t{enc('ParseException')}\t2\t2\timplementation_throw\n")
    recipe["expected_exceptions"][0]["citations"] = ["../outside.java:1"]
    with pytest.raises(ConfigError, match="leaves the source"):
        contracts.requests(recipe, tmp_path, "project")


def test_resolved_contract_cannot_authorize_another_packages_same_named_exception(tmp_path):
    (tmp_path / "Api.java").write_text("public class Api {\n/** @throws ParseException bad input */\npublic void parse() {}\n}\n")
    recipe = {"expected_exceptions": [{"exception": "first.ParseException", "reason": "invalid input",
                                      "citations": ["Api.java:2"]}]}
    proof = {("Api.java", "ParseException"): [{"start": 2, "end": 2, "kind": "javadoc_throws",
                                              "resolved_exception": "second.ParseException"}]}
    caught = [{"line": 7, "exception": "ParseException", "resolved_exception": "first.ParseException"}]
    with pytest.raises(ConfigError, match="public API contract"):
        validate_filters(recipe, caught, tmp_path, "project", public_inventory=proof, require_resolved=True)
    proof[("Api.java", "ParseException")][0]["resolved_exception"] = "first.ParseException"
    checked = validate_filters(recipe, caught, tmp_path, "project", public_inventory=proof, require_resolved=True)
    assert checked[0]["contract"]["resolved_exception"] == "first.ParseException"
    with pytest.raises(ConfigError, match="could not resolve"):
        validate_filters(recipe, [{**caught[0], "resolved_exception": ""}], tmp_path, "project",
                         public_inventory=proof, require_resolved=True)


@pytest.mark.docker
def test_real_javac_distinguishes_public_contracts_from_imports_and_implementation(tmp_path):
    from fbv3.jvm.java_tools import command
    from fbv3.sandbox import docker
    image = JvmConfig().image
    if not docker.image_exists(image):
        pytest.skip("install the pinned Jazzer image")
    source = tmp_path / "Public.java"
    source.write_text('''package p;
import p.ImportOnlyException;
public class Public {
 /** @throws PublicException rejected input */
 public void parse() throws DeclaredException { throw new BodyOnlyException(); }
 /** @throws PrivateException private detail */
 private void hidden() {}
 /** @throws ProtectedException rejected input */
 protected void extend() {}
 public interface Api {
  /** @exception InterfaceException rejected input */
  void read();
  /** @throws PrivateInterfaceException private detail */
  private void hidden() {}
 }
 private static class Hidden {
  /** @throws HiddenException rejected input */
  public void parse() {}
 }
 /** An explicitly documented parse rejection type. */
 public static class DocumentedException extends RuntimeException {}
 public static class UndocumentedException extends RuntimeException {}
}
class PackagePrivate {
 /** @throws InaccessibleException rejected input */
 public void parse() {}
}
''')
    names = ("ImportOnlyException", "PublicException", "DeclaredException", "BodyOnlyException",
             "PrivateException", "ProtectedException", "InterfaceException", "PrivateInterfaceException",
             "HiddenException", "DocumentedException", "UndocumentedException", "InaccessibleException")
    requested = {"expected_exceptions": [{"exception": name, "reason": "test contract", "citations": ["project/Public.java:1-27"]} for name in names]}
    (tmp_path / "requests.tsv").write_text(contracts.requests(requested, tmp_path, "project"))
    (tmp_path / "Fbv3ExceptionContracts.java").write_text(contracts.SOURCE)
    argv = command(["/analysis/Fbv3ExceptionContracts.java", "/analysis", "/analysis/requests.tsv"])
    inspected = docker.run_container(["docker", "run", "--rm", "--network", "none",
        *docker.resource_args(768, 1, 128), "--user", docker.uid_gid(),
        *docker.bind_mount(tmp_path, "/analysis", "ro"), "--entrypoint", argv[0], image, *argv[1:]], timeout=60)
    (tmp_path / "inventory.log").write_bytes(inspected.stdout + inspected.stderr)
    assert inspected.returncode == 0, inspected.stderr.decode()
    records = contracts.inventory(inspected.stdout.decode())
    assert {name for _, name in records} == {"PublicException", "DeclaredException", "ProtectedException",
                                             "InterfaceException", "DocumentedException"}
    for name in names:
        value = {"expected_exceptions": [next(row for row in requested["expected_exceptions"] if row["exception"] == name)]}
        if ("Public.java", name) in records:
            assert validate_filters(value, [{"line": 1, "exception": name}], tmp_path,
                                    "project", public_inventory=records)
        else:
            with pytest.raises(ConfigError, match="public API contract"):
                validate_filters(value, [{"line": 1, "exception": name}], tmp_path,
                                 "project", public_inventory=records)


@pytest.mark.docker
def test_real_javac_resolves_same_named_exceptions_to_distinct_packages(tmp_path):
    from fbv3.jvm.contracts import INVENTORY_SOURCE, inventory
    from fbv3.jvm.java_tools import command
    from fbv3.sandbox import docker
    image = JvmConfig().image
    if not docker.image_exists(image):
        pytest.skip("JVM toolchain is required")
    files = {"a/ParseException.java": "package a; public class ParseException extends RuntimeException {}",
        "b/ParseException.java": "package b; public class ParseException extends RuntimeException {}",
        "api/Api.java": "package api; import b.ParseException; public class Api {\n"
            "/** @throws ParseException bad input */\npublic static void parse() {}\n}",
        "Harness.java": "import a.ParseException; public class Harness { public static void fuzzerTestOneInput(byte[] data) {"
            "try { api.Api.parse(); } catch(ParseException rejected) {} } }"}
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
    (tmp_path / "classes").mkdir()
    (tmp_path / "Fbv3CatchInventory.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "Fbv3ExceptionContracts.java").write_text(contracts.SOURCE)
    recipe = {"expected_exceptions": [{"exception": "a.ParseException", "reason": "invalid input",
                                      "citations": ["api/Api.java:2"]}]}
    (tmp_path / "requests.tsv").write_text(contracts.requests(recipe, tmp_path, "project"))
    def run(arguments, name, tool="java"):
        argv = command(arguments, tool=tool)
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(),
            *docker.bind_mount(tmp_path, "/analysis"), "--entrypoint", argv[0], image, *argv[1:]], timeout=90)
        (tmp_path / name).write_bytes(result.stdout + result.stderr)
        assert result.returncode == 0, result.stderr.decode()
        return result.stdout.decode()
    run(["--release", "8", "-d", "/analysis/classes", *("/analysis/" + name for name in files)], "compile.log", "javac")
    caught = inventory(run(["/analysis/Fbv3CatchInventory.java", "/analysis/Harness.java", "", "/analysis/classes"], "catch.log"))
    public = contracts.inventory(run(["/analysis/Fbv3ExceptionContracts.java", "/analysis", "/analysis/requests.tsv",
                                      "/analysis/classes"], "public.log"))
    assert caught[0]["resolved_exception"] == "a.ParseException"
    assert public[("api/Api.java", "ParseException")][0]["resolved_exception"] == "b.ParseException"
    with pytest.raises(ConfigError, match="public API contract"):
        validate_filters(recipe, caught, tmp_path, "project", public_inventory=public, require_resolved=True)


@pytest.mark.docker
def test_real_javac_accepts_explicit_prose_throws_but_not_negated_or_incidental_links(tmp_path):
    from fbv3.jvm.java_tools import command
    from fbv3.sandbox import docker
    image = JvmConfig().image
    if not docker.image_exists(image):
        pytest.skip("install the pinned Jazzer image")
    (tmp_path / "Public.java").write_text('''public class Public {
 /** If closed, a {@link java.nio.channels.ClosedChannelException} is thrown. */
 public void positive() {}
 /** Throws a {@link java.io.EOFException} when the input ends. */
 public void active() {}
 /** Never throws a {@link java.io.IOException}. */
 public void negativeActive() {}
 /** No {@link java.lang.IllegalArgumentException} is thrown. */
 public void negativePassive() {}
 /** A {@link java.lang.IllegalStateException} is not thrown. */
 public void negativeAfter() {}
 /** See {@link java.lang.NullPointerException} for an unrelated condition. */
 public void incidental() {}
 /** A {@link java.lang.UnsupportedOperationException} is thrown. */
 private void hidden() {}
 /** Doesn't throw {@link java.lang.NumberFormatException}. */
 public void contraction() {}
 /** Returns without throwing a {@link java.lang.ArithmeticException}. */
 public void without() {}
}
''')
    names = ("ClosedChannelException", "EOFException", "IOException", "IllegalArgumentException",
             "IllegalStateException", "NullPointerException", "UnsupportedOperationException",
             "NumberFormatException", "ArithmeticException")
    requested = {"expected_exceptions": [{"exception": name, "reason": "public contract",
        "citations": ["Public.java:1-20"]} for name in names]}
    (tmp_path / "requests.tsv").write_text(contracts.requests(requested, tmp_path, "project"))
    (tmp_path / "Fbv3ExceptionContracts.java").write_text(contracts.SOURCE)
    argv = command(["/analysis/Fbv3ExceptionContracts.java", "/analysis", "/analysis/requests.tsv", ""])
    inspected = docker.run_container(["docker", "run", "--rm", "--network", "none",
        *docker.resource_args(768, 1, 128), "--user", docker.uid_gid(),
        *docker.bind_mount(tmp_path, "/analysis", "ro"), "--entrypoint", argv[0], image, *argv[1:]], timeout=60)
    (tmp_path / "inventory.log").write_bytes(inspected.stdout + inspected.stderr)
    assert inspected.returncode == 0, inspected.stderr.decode()
    records = contracts.inventory(inspected.stdout.decode())
    assert {name for _, name in records} == {"ClosedChannelException", "EOFException"}
    assert records[("Public.java", "ClosedChannelException")][0]["resolved_exception"] == "java.nio.channels.ClosedChannelException"
    assert all(row["kind"] == "javadoc_throw_prose" for rows in records.values() for row in rows)


@pytest.mark.docker
def test_actual_netty_prose_contract_recovers_original_rejected_recipe(tmp_path):
    from fbv3.jvm.contracts import INVENTORY_SOURCE, inventory
    from fbv3.jvm.evidence import save
    from fbv3.jvm.java_tools import command
    from fbv3.jvm.launch import resolve_analysis_class_path
    from fbv3.sandbox import docker
    failed, completed = (os.environ.get(key) for key in (
        "FBV3_TEST_JVM_CHAIN_ANALYSIS_RUN", "FBV3_TEST_JVM_CHAIN_BLIND_RUN"))
    if not failed or not completed:
        pytest.skip("set original Netty model failure and completed runtime")
    root, previous = Path(failed).resolve(), Path(completed).resolve()
    for location in (root, previous):
        source = json.loads((location / "results/source.json").read_text())
        assert source["source_commit"] == "6416031822ea659beb0a684b16f15680b9282c78" and not source["source_dirty"]
    recipe = json.loads((root / "recipes/1.json").read_text())
    runtime = json.loads((previous / "lg/jvm/jvm-runtime.json").read_text())
    output = previous / "lg/jvm/out/address"
    classpath = ":".join([*("/out/" + name for name in resolve_analysis_class_path(runtime["recipe"], output)),
                          "/opt/jazzer/jazzer_standalone.jar"])
    (tmp_path / "Fbv3ExceptionContracts.java").write_text(contracts.SOURCE)
    (tmp_path / "Fbv3CatchInventory.java").write_text(INVENTORY_SOURCE)
    (tmp_path / "requests.tsv").write_text(contracts.requests(recipe, root / "source", "netty"))
    def inspect(arguments, name):
        argv = command(arguments)
        result = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(),
            *docker.bind_mount(tmp_path, "/analysis", "ro"), *docker.bind_mount(root / "source", "/source", "ro"),
            *docker.bind_mount(root / "builds/1/harness", "/harness", "ro"),
            *docker.bind_mount(output, "/out", "ro"), "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=120)
        (tmp_path / name).write_bytes(result.stdout + result.stderr)
        assert result.returncode == 0, result.stderr.decode()
        return result.stdout.decode()
    old = contracts.inventory((root / "builds/1/exception-contract-inventory.log").read_text())
    catches = inventory((root / "builds/1/exception-inventory.log").read_text())
    with pytest.raises(ConfigError, match="ClosedChannelException is supported only"):
        validate_filters(recipe, catches, root / "source", "netty", public_inventory=old)
    parsed = contracts.inventory(inspect(["/analysis/Fbv3ExceptionContracts.java", "/source",
                                         "/analysis/requests.tsv"], "parsed.log"))
    assert validate_filters(recipe, catches, root / "source", "netty", public_inventory=parsed)
    caught = inventory(inspect(["/analysis/Fbv3CatchInventory.java", "/harness/" + recipe["harness_path"],
                                "", classpath], "catches.log"))
    public = contracts.inventory(inspect(["/analysis/Fbv3ExceptionContracts.java", "/source",
                                         "/analysis/requests.tsv", classpath], "resolved.log"))
    checked = validate_filters(recipe, caught, root / "source", "netty", public_inventory=public, require_resolved=True)
    closed = next(item for item in checked if item["resolved_exception"] == "java.nio.channels.ClosedChannelException")
    assert any(row["kind"] == "javadoc_throw_prose" for row in closed["contract"]["evidence"])
    save(tmp_path / "control.json", {"source_commit": source["source_commit"], "catches": checked,
        "scope": "Public exception contract only; original recipe still requires build and independent harness review"})


@pytest.mark.docker
def test_real_retained_library_contracts_remain_valid(tmp_path):
    from fbv3.jvm.evidence import save
    from fbv3.jvm.java_tools import command
    from fbv3.sandbox import docker
    locations = os.environ.get("FBV3_TEST_JVM_CONTRACT_RUNS")
    if not locations:
        pytest.skip("set a JSON list of completed real JVM runs")
    results = []
    for index, location in enumerate(json.loads(locations)):
        root = Path(location).resolve()
        outcome = json.loads((root / "result.json").read_text())
        assert outcome["source"]["source_dirty"] is False
        runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
        old = json.loads((root / "lg/jvm/exception-contracts.json").read_text())["catches"]
        assert old, "select a run with actual exception filters"
        directory = tmp_path / str(index)
        directory.mkdir()
        (directory / "Fbv3ExceptionContracts.java").write_text(contracts.SOURCE)
        (directory / "requests.tsv").write_text(contracts.requests(runtime["recipe"], root / "source", outcome["project"]))
        argv = command(["/analysis/Fbv3ExceptionContracts.java", "/source", "/analysis/requests.tsv"])
        inspected = docker.run_container(["docker", "run", "--rm", "--network", "none",
            *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(),
            *docker.bind_mount(directory, "/analysis", "ro"), *docker.bind_mount(root / "source", "/source", "ro"),
            "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=90)
        (directory / "inventory.log").write_bytes(inspected.stdout + inspected.stderr)
        assert inspected.returncode == 0, inspected.stderr.decode()
        checked = validate_filters(runtime["recipe"], old, root / "source", outcome["project"],
                                   public_inventory=contracts.inventory(inspected.stdout.decode()))
        assert len(checked) == len(old)
        results.append({"run": str(root), "source": outcome["source"], "image": runtime["image"], "catches": checked})
    save(tmp_path / "result.json", {"runs": results})


@pytest.mark.docker
def test_real_retained_library_contracts_bind_to_compiled_exception_types(tmp_path):
    from fbv3.jvm.contracts import INVENTORY_SOURCE, inventory
    from fbv3.jvm.evidence import save
    from fbv3.jvm.java_tools import command
    from fbv3.jvm.launch import resolve_analysis_class_path, sources
    from fbv3.sandbox import docker
    locations = os.environ.get("FBV3_TEST_JVM_CONTRACT_RUNS")
    if not locations:
        pytest.skip("set a JSON list of completed real JVM runs")
    results = []
    for index, location in enumerate(json.loads(locations)):
        root = Path(location).resolve()
        outcome = json.loads((root / "result.json").read_text())
        assert outcome["source"]["source_dirty"] is False
        runtime = json.loads((root / "lg/jvm/jvm-runtime.json").read_text())
        recipe, output = runtime["recipe"], root / "lg/jvm/out/address"
        old = json.loads((root / "lg/jvm/exception-contracts.json").read_text())["catches"]
        assert old
        directory = tmp_path / str(index)
        directory.mkdir()
        (directory / "Fbv3CatchInventory.java").write_text(INVENTORY_SOURCE)
        (directory / "Fbv3ExceptionContracts.java").write_text(contracts.SOURCE)
        (directory / "requests.tsv").write_text(contracts.requests(recipe, root / "source", outcome["project"]))
        classpath = ":".join([*("/out/" + name for name in resolve_analysis_class_path(recipe, output)),
            "/opt/jazzer/jazzer_standalone.jar"])
        def inspect(arguments, name):
            argv = command(arguments)
            result = docker.run_container(["docker", "run", "--rm", "--network", "none",
                *docker.resource_args(1024, 1, 128), "--user", docker.uid_gid(),
                *docker.bind_mount(directory, "/analysis", "ro"), *docker.bind_mount(root / "source", "/source", "ro"),
                *docker.bind_mount(root / "lg/jvm/harness", "/harness", "ro"), *docker.bind_mount(output, "/out", "ro"),
                "--entrypoint", argv[0], runtime["image"], *argv[1:]], timeout=120)
            (directory / name).write_bytes(result.stdout + result.stderr)
            assert result.returncode == 0, result.stderr.decode()
            return result.stdout.decode()
        caught = []
        for n, name in enumerate(sources(recipe)):
            caught.extend({**item, "file": name} for item in inventory(inspect([
                "/analysis/Fbv3CatchInventory.java", "/harness/" + name,
                recipe.get("target_method", "") if name == recipe["harness_path"] else "", classpath], f"catches-{n}.log")))
        public = contracts.inventory(inspect(["/analysis/Fbv3ExceptionContracts.java", "/source",
            "/analysis/requests.tsv", classpath], "contracts.log"))
        checked = validate_filters(recipe, caught, root / "source", outcome["project"],
                                   public_inventory=public, require_resolved=True)
        assert len(checked) == len(old)
        assert all(item["resolved_exception"] == item["contract"]["resolved_exception"] for item in checked)
        results.append({"run": str(root), "source": outcome["source"], "image": runtime["image"], "catches": checked})
    save(tmp_path / "result.json", {"runs": results})
