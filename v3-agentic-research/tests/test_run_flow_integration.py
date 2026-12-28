"""A whole run with real containers for every language: harness stage, then directed.

The scripted sessions submit one true and one false hypothesis; the true one gets a real input."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from flow_helpers import LANGUAGES, ScriptedPool, make_task

from fbv3.run import Runner
from fbv3.common.sandbox import docker
from fbv3.common.store import Store

pytestmark = pytest.mark.docker
EXPOSING = b"Bcdefghijk"


class RunPool(ScriptedPool):
    def run(self, role, *, scope, **kwargs):
        if scope != "directed":
            return super().run(role, **kwargs)
        kwargs["ctx"]["submission_role"] = "directed_" + role
        return super().run(role, **kwargs)

    def harness_writer(self, name, ctx, out):
        return "harness_code.json", {"code": self.language.code(name), "notes": ""}

    def __getattr__(self, name):
        if name.startswith("directed_"):  # roles this script has nothing to say for
            return lambda *_: ("report.md", "nothing")
        raise AttributeError(name)

    def directed_mapper(self, name, ctx, out):
        entry = self.language.entries["deep"]
        (out / "functions.jsonl").write_text(json.dumps({"name": entry, "file": "parser.c", "reason": "entry"}) + "\n")
        return "report.md", "mapped"

    def directed_finder(self, name, ctx, out):
        function = ctx["function"]
        if "deep" in function["name"]:
            (out / "vhs.jsonl").write_text("".join(json.dumps({
                "local_id": c * 12, "function_name": function["name"], "function_file": function["file"],
                "description": text, "finder_score": score}) + "\n"
                # The false lead costs no time, so it goes first and a busy machine cannot crowd it out.
                for c, text, score in (("a", "copies too much", .8), ("b", "false lead", .9))))
        return "finder_assessment.json", {"version": 1, "function": function["name"], "file": "", "status": "complete", "evidence": "read it",
                                          "citations": ["parser.c:1"], "remaining": ""}

    def directed_verifier(self, name, ctx, out):
        true = self.store.get_vh(ctx["vh_id"])["description"] == "copies too much"
        signature = self.probe(ctx, out)["fault"]["signature_short"] if true and ctx.get("jvm") else ""
        return "verdict.json", {"score": .9 if true else .1, "evidence": "checked", "poc_signature": signature}

    @staticmethod
    def probe(ctx, out):
        """jvm_probe on the exposing input, as the session's own tool call would run it."""
        from fbv3.core.jvm.probe import execute
        path = out / "input"
        path.write_bytes(EXPOSING)
        return execute({**ctx, "role": "poc", "session_id": out.parent.name}, path, 60, measure_coverage=False)

    def directed_poc(self, name, ctx, out):
        if ctx.get("jvm"):
            self.probe(ctx, out)
            return "report.md", "probed"
        (Path(ctx["pocs_dir"]) / "one.bin").write_bytes(EXPOSING)
        return "poc_result.json", {"blob": "one.bin"}


@pytest.mark.parametrize("name", LANGUAGES)
def test_a_run_goes_from_a_logic_group_to_a_reproduced_hypothesis(tmp_path, name):
    language = LANGUAGES[name]
    if not docker.image_exists(language.image):
        pytest.skip(f"needs {language.image}")
    task = make_task(name, tmp_path / "source", ("deep",), stages=["harness", "directed"],
                     directed={"duration_seconds": 210 if name == "jvm" else 100, "coverage_interval_s": 20, "context_guidance": True})
    runner = Runner(task, out_dir=tmp_path / "run")
    script = RunPool(language, tmp_path)
    script.store = runner.store
    runner.pool.run = script.run
    summary = runner.run()
    assert summary["status"] == "completed", summary
    store = Store(tmp_path / "run")
    try:
        harness, = store.harnesses()
        assert harness.status == "accepted" and harness.usable
        result, = summary["harness_runs"]
        by_text = {vh["description"]: vh for vh in store.vhs("deep")}
        assert by_text["copies too much"]["status"] == "poc_generated", (by_text, result)
        assert by_text["false lead"]["status"] == "rejected"
        crash = next(c for c in store.crashes("deep") if c["id"] == by_text["copies too much"]["crash_id"])
        assert crash["version"] == 1 and language.crash in crash["crash_class"]
        assert result["coverage_final"]["functions_covered"] >= 1 and result["corpus_inputs"] > 0
        assert result["functions_analysed"] == result["functions_queued"] > 0
        assert result["exploration"]["mode"] == "directed" and result["context_guidance"]["seeds"] > 0
        assert not result.get("fuzzer_errors"), result["fuzzer_errors"]
        assert (tmp_path / "run/report.md").is_file()
    finally:
        store.close()


@pytest.mark.parametrize("mode", ["normal", "medium"])
@pytest.mark.parametrize("name", LANGUAGES)
def test_a_run_fuzzes_from_the_written_corpus_and_analyses_no_function(tmp_path, name, mode):
    language = LANGUAGES[name]
    if not docker.image_exists(language.image):
        pytest.skip(f"needs {language.image}")
    task = make_task(name, tmp_path / "source", ("deep",), stages=["harness", "directed"],
                     directed={"mode": mode, "duration_seconds": 150 if name == "jvm" else 90, "coverage_interval_s": 10, "breaker_stall_seconds": 20})
    runner = Runner(task, out_dir=tmp_path / "run")
    script = RunPool(language, tmp_path)

    def corpus(name, ctx, out):
        seeds = out.parent / "work/seeds"
        seeds.mkdir(parents=True)
        (seeds / "valid").write_bytes(b"{written by the corpus agent}")
        (seeds / "exposing").write_bytes(EXPOSING)
        return "report.md", "written"
    script.directed_corpus = corpus
    runner.pool.run = script.run
    summary = runner.run()
    assert summary["status"] == "completed", summary
    result, = summary["harness_runs"]
    roles = [kind for kind, *_ in script.sessions if kind.startswith("directed_")]
    assert roles[0] == "directed_corpus" and roles.count("directed_corpus") == 1
    assert set(roles[1:]) == ({"directed_breaker"} if mode == "medium" else set())
    assert result["exploration"]["mode"] == mode and result["functions_queued"] == result["vhs"] == 0
    assert result["seeds"] == 2 and result["crashes"] >= 1, "the crashing input of the corpus was lost"
    assert result["coverage_final"]["functions_covered"] >= 1 and not result["fuzzer_errors"]
