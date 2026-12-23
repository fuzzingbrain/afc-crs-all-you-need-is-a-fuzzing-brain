import json

from fbv3.core.jvm.hypotheses import snapshot
from fbv3.common.store import Store


def test_history_preserves_failed_evidence_and_ranks_related_source(tmp_path):
    store = Store(tmp_path / "run")
    try:
        store.start_run("history", {})
        related = store.create_vh("jvm", function_name="p.Parser.load(Ljava/lang/String;)V", function_file="p/Parser.java",
                                  description="source-backed root cause " * 100, finder_score=.5)
        store.update_vh(related, score=.75, verification_notes="The original input had the wrong constructor argument.")
        store.move_vh(related, "poc_failed")
        other = store.create_vh("jvm", function_name="p.Other.read()V", function_file="p/Other.java",
                                description="different root cause", finder_score=1)
        path = tmp_path / "state/jvm-hypotheses.json"
        value = snapshot(store.vhs("jvm"), {"name": "p.Parser.read()V", "file": "p/Parser.java"}, "a" * 64, path, limit=1)
        assert value["total"] == 2 and value["omitted"] == 1
        assert value["hypotheses"][0]["id"] == related
        assert value["hypotheses"][0]["status"] == "poc_failed"
        assert value["hypotheses"][0]["description_truncated"]
        full = json.loads(path.read_text())
        assert {row["id"] for row in full["hypotheses"]} == {related, other}
        assert full["hypotheses"][0]["description"] == store.get_vh(related)["description"]
        assert {row["id"] for row in store.vhs("jvm")} == {related, other}
    finally:
        store.close()
