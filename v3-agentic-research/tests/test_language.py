import json

from fbv3.config import Task
from fbv3.language import resolve_language


def source(root):
    root.mkdir(parents=True, exist_ok=True)
    (root / "api.h").write_text("int parse_bytes(const char *data, unsigned size);\n")
    (root / "api.c").write_text("int parse_bytes(const char *data, unsigned size) { return size; }\n")
    return root


def test_language_comes_from_the_primary_sources_before_tests(tmp_path):
    src = source(tmp_path / "src")
    (src / "tests").mkdir()
    (src / "tests/example.cpp").write_text("// optional C++ test\n")
    assert resolve_language(src)["language"] == "c"
    (src / "parser.cpp").write_text("// core C++ source\n")
    decision = resolve_language(src)
    assert decision["language"] == "c++" and decision["reason"] == "source_files" and "parser.cpp" in decision["evidence"]


def test_resolved_language_is_persisted_for_builds_and_continuations(tmp_path):
    from fbv3.run import Runner
    src = source(tmp_path / "src")
    (src / "parser.cpp").write_text("// core C++ source\n")
    task = Task.from_dict({"name": "p", "project": "p", "source_dir": str(src), "language": "auto",
                           "stages": ["threat_model_discovery"]})
    runner = Runner(task, out_dir=tmp_path / "run")
    try:
        runner.run_id = runner.store.start_run(task.name, task.to_dict())
        runner._resolve_language(src)
        assert task.language == "c++" and json.loads(runner.store.run()["task"])["language"] == "c++"
        saved = json.loads((runner.run_dir / "results/language.json").read_text())
        assert saved["requested"] == "auto" and saved["language"] == "c++" and saved["reason"] == "source_files"
    finally:
        runner.store.close()
