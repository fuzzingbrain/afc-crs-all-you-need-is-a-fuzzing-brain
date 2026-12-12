"""Compare the actual generated Java property checker with byte predicates."""
import base64

import pytest

from fbv3.config import JvmConfig
from fbv3.jvm.java_tools import command
from fbv3.jvm.properties import API_EXCEPTION, api_source, matches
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
