import base64

import pytest

from fbv3.core.jvm.class_info import FORMAT, launcher, parse


def test_class_inspection_requires_complete_matching_member_inventory():
    def enc(value):
        return base64.b64encode(value.encode()).decode()
    header = "H\t" + FORMAT + "\t21\t" + enc("p.C") + "\t" + enc("file:/out/p/C.class") + "\t" + "a" * 64 + "\tpublic\t"
    header += "\t" + enc("java.lang.Object") + "\t" + enc("java.util.List,java.io.Serializable") + "\t1\n"
    row = "C\t" + enc("p.C") + "\t" + enc("<init>") + "\t" + enc("(Ljava/lang/String;)V") + "\t1\t\n"
    result = parse((header + row + "Z\t1\n").encode(), "p.C", "public")
    assert result["members"][0]["descriptor"] == "(Ljava/lang/String;)V"
    assert result["superclass"] == "java.lang.Object" and result["interfaces"] == ["java.util.List", "java.io.Serializable"]
    with pytest.raises(ValueError, match="did not finish"):
        parse((header + row).encode(), "p.C", "public")
    with pytest.raises(ValueError, match="identity"):
        parse((header + row + "Z\t1\n").encode(), "p.Other", "public")


def test_class_inspection_preserves_runtime_paths_and_literal_shell_values():
    recipe = {"jvm_args": ["--module-path={runtime}/modules", "--add-modules=app"],
        "runtime_env": {"EXAMPLE": "literal $(false) {runtime}"}, "workdir_files": ["config/app.properties"],
        "runtime_setup_sh": "true"}
    text = launcher(recipe, "fuzz_parse", ["harness"], "p.Outer$Inner", "public")
    assert "$here/fuzz_parse-setup.sh" in text and "FBV3_JVM_WORKDIR" in text
    assert "'p.Outer$Inner'" in text and "'literal $(false) '" in text
    assert "--module-path=" in text and ":/out/harness:" in text
