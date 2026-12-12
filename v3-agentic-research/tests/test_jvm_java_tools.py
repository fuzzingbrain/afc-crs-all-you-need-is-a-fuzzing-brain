import json
import os
import subprocess

import pytest

from fbv3.jvm.java_tools import command, versions


def test_analysis_jdk_preserves_target_version_and_literal_arguments(tmp_path):
    target = tmp_path / "target"
    tools = tmp_path / "modern tools"
    target.mkdir()
    (tools / "bin").mkdir(parents=True)
    (target / "java").write_text("#!/bin/sh\nprintf '    java.specification.version = 1.8\\n' >&2\n")
    (target / "java").chmod(0o755)
    helper = tools / "bin/java"
    helper.write_text("#!/usr/bin/python3\nimport json,sys\n"
                      "if '-XshowSettings:properties' in sys.argv: print('    java.specification.version = 21',file=sys.stderr)\n"
                      "else: print(json.dumps(sys.argv[1:]))\n")
    helper.chmod(0o755)
    arguments = ["-cp", "path with spaces", "$(do-not-execute)", "a'quoted"]
    result = subprocess.run(command(arguments, target_version=True), text=True, capture_output=True,
        env={**os.environ, "PATH": str(target) + ":/usr/bin:/bin", "FBV3_JAVA_TOOLS_HOME": str(tools)})
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == ["-Dfbv3.targetJavaVersion=8", *arguments]


def test_missing_analysis_jdk_is_an_explicit_failure(tmp_path):
    result = subprocess.run(command(["-version"]), text=True, capture_output=True,
        env={**os.environ, "FBV3_JAVA_TOOLS_HOME": str(tmp_path / "missing")})
    assert result.returncode == 2
    assert "analysis JDK is unavailable" in result.stderr


def test_runtime_and_analysis_versions_are_kept_separate():
    assert versions("    fbv3.targetJavaVersion = 8\n    java.specification.version = 21\n") == {"target": 8, "analysis": 21}
    with pytest.raises(ValueError, match="targetJavaVersion"):
        versions("java.specification.version = 21\n")
