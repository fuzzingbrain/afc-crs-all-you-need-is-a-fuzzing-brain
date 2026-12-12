"""Compare the actual generated Java property checker with byte predicates."""
import base64
import hashlib
import json
import struct

import pytest

from fbv3.config import JvmConfig
from fbv3.jvm.java_tools import command
from fbv3.jvm.properties import API_EXCEPTION, api_source, implementation_sha256, matches
from fbv3.sandbox import docker

pytestmark = pytest.mark.docker


def test_generated_java_property_api_matches_overlapping_binary_and_ascii_cases(tmp_path):
    image = JvmConfig().image + "-jdk8"
    if not docker.image_exists(image):
        pytest.skip("install the target JDK 8 image")
    patterns = [(b"ababac", False), (b"</script", True), (b"\x00\xffA", False), (b"A\xff", True)]
    items = [{"id": "check_" + str(index), "description": "Independent checker comparison", "citations": ["README:1"],
              "check": {"kind": "forbidden_bytes", "value_base64": base64.b64encode(needle).decode(),
                        "ascii_case_insensitive": insensitive}} for index, (needle, insensitive) in enumerate(patterns)]
    (tmp_path / "PropertyChecks.java").write_text(api_source({"semantic_properties": items}))
    (tmp_path / "Main.java").write_text('''import fbv3.api.PropertyChecks;
public class Main { public static void main(String[] args) {
 if(args[1].equals("null-string"))PropertyChecks.check(args[0],(String)null);
 else if(args[1].equals("null-bytes"))PropertyChecks.check(args[0],(byte[])null);
 else PropertyChecks.check(args[0],java.util.Base64.getDecoder().decode(args[1]));
}}''')
    def invoke(args):
        return docker.run_container(["docker", "run", "--rm", "--network", "none", *docker.resource_args(512, 1, 128),
            "--user", docker.uid_gid(), "--entrypoint", args[0], *docker.bind_mount(tmp_path, "/out"), image, *args[1:]], timeout=60)
    built = invoke(command(["--release", "8", "-g", "-d", "/out/classes", "/out/PropertyChecks.java", "/out/Main.java"], tool="javac"))
    assert built.returncode == 0, built.stderr.decode(errors="replace")
    cases = [b"", b"ababababac", b"abababa", b"x</ScRiPt>y", b"\\u003c/script", b"\x00\xffA", b"a\xff", b"\xc1\xff"]
    for item in items:
        for sentinel in ("null-string", "null-bytes"):
            assert invoke(["java", "-cp", "/out/classes", "Main", item["id"], sentinel]).returncode == 0
        for value in cases:
            result = invoke(["java", "-cp", "/out/classes", "Main", item["id"], base64.b64encode(value).decode()])
            expected = matches(item["check"], value)
            assert (result.returncode != 0) == expected
            assert (API_EXCEPTION + ": FBV3_PROPERTY:" + item["id"] in result.stderr.decode()) == expected


def test_generated_java_integer_checks_match_independent_big_endian_oracle(tmp_path):
    image = JvmConfig().image + "-jdk8"
    if not docker.image_exists(image):
        pytest.skip("install the target JDK 8 image")
    specs = [{"kind": "integer_range", "minimum": -7, "maximum": 1024},
             {"kind": "allowed_integers", "values": [100, 413, 417]},
             {"kind": "allowed_integers", "values": [-(1 << 63), (1 << 63) - 1]},
             {"kind": "integer_range", "minimum": -(1 << 63), "maximum": (1 << 63) - 1}]
    items = [{"id": "check_" + str(i), "description": "Independent numeric checker comparison",
              "citations": ["README:1"], "check": spec} for i, spec in enumerate(specs)]
    items.append({"id": "bytes", "description": "Overload check", "citations": ["README:1"],
                  "check": {"kind": "forbidden_bytes", "value_base64": "eA==", "ascii_case_insensitive": False}})
    code = api_source({"semantic_properties": items})
    (tmp_path / "PropertyChecks.java").write_text(code)
    (tmp_path / "Main.java").write_text('''import fbv3.api.PropertyChecks;
public class Main { public static void main(String[] args) {
 for(int i=0;i<args.length;i+=2) {
  try { if(args[i+1].equals("null-bytes"))PropertyChecks.check(args[i],(byte[])null);
   else PropertyChecks.check(args[i],Long.parseLong(args[i+1]));
   System.out.println("pass");
  } catch(PropertyChecks.Violation e) {System.out.println("violation");}
  catch(IllegalArgumentException e) {System.out.println("type-error");}
 }
}}''')
    def invoke(args):
        return docker.run_container(["docker", "run", "--rm", "--network", "none", *docker.resource_args(512, 1, 128),
            "--user", docker.uid_gid(), "--entrypoint", args[0], *docker.bind_mount(tmp_path, "/out"), image, *args[1:]], timeout=60)
    built = invoke(command(["--release", "8", "-g", "-d", "/out/classes", "/out/PropertyChecks.java", "/out/Main.java"], tool="javac"))
    assert built.returncode == 0, built.stderr.decode(errors="replace")
    cases = [-(1 << 63), -8, -7, -1, 0, 99, 100, 413, 417, 1024, 1025, (1 << 63) - 1]
    arguments = [arg for item in items[:-1] for value in cases for arg in (item["id"], str(value))]
    expected = ["violation" if matches(item["check"], struct.pack(">q", value)) else "pass"
                for item in items[:-1] for value in cases]
    arguments += ["check_0", "null-bytes", "bytes", "0", "unknown", "0"]
    expected += ["type-error"] * 3
    actual = invoke(["java", "-cp", "/out/classes", "Main", *arguments])
    assert actual.returncode == 0 and actual.stdout.decode().splitlines() == expected, actual.stderr.decode(errors="replace")
    (tmp_path / "control.json").write_text(json.dumps({"image": image,
        "implementation_sha256": implementation_sha256(), "source_sha256": hashlib.sha256(code.encode()).hexdigest(),
        "numeric_cases": len(expected) - 3, "type_error_cases": 3, "results": expected}, indent=2) + "\n")
