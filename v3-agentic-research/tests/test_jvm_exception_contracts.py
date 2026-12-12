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
