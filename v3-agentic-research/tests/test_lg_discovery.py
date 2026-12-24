import json
import threading
import time
from types import SimpleNamespace

import pytest

from fbv3.discovery import lg_discovery, threat_model_discovery
from fbv3.common.config import Task
from fbv3.common.sandbox.workspace import Workspace
from fbv3.common.store import Store
from fbv3.agent.tools import server


@pytest.fixture(autouse=True)
def cache(tmp_path, monkeypatch):
    monkeypatch.setattr(lg_discovery, "cache_dir", lambda project: tmp_path / "cache" / project.lower())
    return tmp_path / "cache"


def source(root):
    (root / "lib").mkdir(parents=True, exist_ok=True)
    (root / "lib/api.h").write_text("int parse_bytes(const char *data, unsigned size);\n"
                                    "int decode_frame(const char *data, unsigned size);\n")
    (root / "lib/api.c").write_text("static int scan_table(const char *p) { return *p; }\n"
                                    "int parse_bytes(const char *data, unsigned size) { return scan_table(data); }\n"
                                    "int decode_frame(const char *data, unsigned size) { return size; }\n")
    (root / "fuzz").mkdir(exist_ok=True)
    (root / "fuzz/parse_fuzzer.c").write_text("int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) "
                                              "{ return parse_bytes((const char *)d, n); }\n")
    return root


def lg(name="byte buffer parsing", entries=("parse_bytes",), core=("scan_table",)):
    return {"name": name, "entry_functions": list(entries), "core_functions": list(core),
            "description": "Parses attacker-controlled bytes into a table.",
            "related_file_paths": {"lib/api.c": "defines the parser", "/src/lib/api.h": "declares the API"}}


def test_a_valid_lg_is_normalized(tmp_path):
    src = source(tmp_path / "src")
    value, error = lg_discovery.check(lg(), src, [])
    assert not error
    assert value["related_file_paths"] == {"lib/api.c": "defines the parser", "lib/api.h": "declares the API"}


def test_invented_functions_and_paths_are_rejected(tmp_path):
    src = source(tmp_path / "src")
    for bad, reason in ((lg(entries=("invented_api",)), "invented_api"), (lg(core=("made_up",)), "made_up"),
                        ({**lg(), "related_file_paths": {"lib/missing.c": "nothing"}}, "does not exist"),
                        ({**lg(), "related_file_paths": {"../outside.c": "escape"}}, "does not exist"),
                        (lg(entries=("parse_bytes (api.c)",)), "not a function name")):
        value, error = lg_discovery.check(bad, src, [])
        assert value is None and reason in error


def test_existence_does_not_depend_on_the_related_files(tmp_path):
    src = source(tmp_path / "src")
    value, error = lg_discovery.check({**lg(), "related_file_paths": {"lib/api.h": "declarations only"}}, src, [])
    assert value and not error  # scan_table is defined only in api.c, which is not listed


def test_the_name_must_describe_the_functionality(tmp_path):
    src = source(tmp_path / "src")
    value, error = lg_discovery.check(lg(name="parse_bytes"), src, [])
    assert value is None and "not repeat an entry function" in error


def test_only_an_exact_repeat_is_rejected(tmp_path):
    src = source(tmp_path / "src")
    known = [{**lg(entries=("parse_bytes",), core=("scan_table",)), "origin": "cache"}]
    value, error = lg_discovery.check(lg(name="Byte Buffer Parsing", core=("scan_table",)), src, known)
    assert value is None and '"origin": "cache"' in error and "not instructions" in error
    # Sharing an entry, or the same functions under another name, is the agent's judgement.
    assert lg_discovery.check(lg(core=()), src, known)[0]
    assert lg_discovery.check(lg(entries=("parse_bytes", "decode_frame")), src, known)[0]
    assert lg_discovery.check(lg(name="table scanning"), src, known)[0]


def test_jvm_functions_keep_their_descriptors(tmp_path):
    src = tmp_path / "src"
    (src / "org/x").mkdir(parents=True)
    (src / "org/x/Parser.java").write_text("package org.x;\npublic class Parser {\n  public Parser() {}\n"
                                           "  public void parse(String s) { Lexer.scan(s); }\n}\n")
    (src / "org/x/Lexer.java").write_text("package org.x;\nclass Lexer { static void scan(String s) {} }\n")
    item = {"name": "expression parsing", "entry_functions": ["org.x.Parser.parse(Ljava/lang/String;)V"],
            "core_functions": ["org.x.Parser.<init>()V", "org.x.Lexer.scan(Ljava/lang/String;)V"],
            "description": "Parses untrusted expressions.", "related_file_paths": {"org/x/Parser.java": "entry"}}
    value, error = lg_discovery.check(item, src, [])
    assert not error and value["entry_functions"] == ["org.x.Parser.parse(Ljava/lang/String;)V"]
    item["entry_functions"] = ["org.x.Parser.render(Ljava/lang/String;)V"]
    assert "render" in lg_discovery.check(item, src, [])[1]


def test_existing_fuzzers_are_found_per_language(tmp_path):
    src = source(tmp_path / "src")
    (src / "JsonFuzzer.java").write_text("public class JsonFuzzer { public static void fuzzerTestOneInput(byte[] d) {} }\n")
    assert lg_discovery.find_fuzzers(src, "c") == ["fuzz/parse_fuzzer.c"]
    assert lg_discovery.find_fuzzers(src, "java") == ["JsonFuzzer.java"]


def test_the_cache_is_the_known_lgs(tmp_path, cache):
    task = Task(name="run", project="Lib")
    lg_discovery.remember("Lib", lg(), run_id="r1")
    lg_discovery.remember("Lib", lg(), run_id="r2")  # repeated lines are read once
    (cache / "lib/lgs.jsonl").open("a").write("not json\n")
    rows = lg_discovery.known(task)
    assert [(r["name"], r["origin"]) for r in rows] == [("byte buffer parsing", "cache")]


def _discover(tmp_path, monkeypatch, max_lgs, script, deadline=None, status="completed", error="", **task_fields):
    root = tmp_path / "run"
    ws = Workspace(root / "shared", run_id="run").layout()
    source(ws.path("src"))
    ws.container = "test"
    task = Task.from_dict({"name": "p", "project": "p", "language": "c", "backend": "claude,codex", "source_dir": str(ws.path("src")),
                           "stages": ["threat_model_discovery"], "max_lgs": max_lgs, **task_fields})
    store = Store(root)
    store.start_run("p", task.to_dict())

    class Pool:
        stopped = threading.Event()
        over = False

        def __init__(self):
            self.calls, self.deadline = [], deadline

        def run(self, role, **kwargs):
            number = len(self.calls)
            self.calls.append({"role": role, **kwargs})
            session = tmp_path / f"session-{number}"
            (session / "out").mkdir(parents=True)
            monkeypatch.setattr(server, "CTX", {"ws_root": str(ws.root), "session_dir": str(session), **kwargs["ctx"]})
            script[number](server)
            return SimpleNamespace(session_id=str(number + 1), out_dir=session / "out", status=status, error=error, role=role, backend="codex")

    pool = Pool()
    result = threat_model_discovery.run(task, store, pool, ws, run_id=store.run_id, run_dir=root)
    store.close()
    return result, pool, root


def submit(item):
    return lambda srv: srv.submit_lg(item)["ok"] or pytest.fail("rejected")


def test_each_lg_is_chosen_in_its_own_session_and_cached_at_once(tmp_path, monkeypatch, cache):
    second = lg(name="frame decoding", entries=("decode_frame",), core=())
    result, pool, root = _discover(tmp_path, monkeypatch, 2, [submit(lg()), submit(second)])
    assert [item["name"] for item in result["lgs"]] == ["byte buffer parsing", "frame decoding"]
    assert [h.name for h in result["harnesses"]] == ["byte_buffer_parsing", "frame_decoding"]
    assert result["harnesses"][0].entries[0] == "parse_bytes" and "scan_table" in result["harnesses"][0].lg.core_functions
    assert pool.calls[0]["role"] == "lg_discoverer" and pool.calls[0]["tools"] == ("exec", "submit_lg")
    assert "fuzz/parse_fuzzer.c" in pool.calls[0]["task"] and "byte buffer parsing" in pool.calls[1]["task"]
    cached = [json.loads(line) for line in (cache / "p/lgs.jsonl").read_text().splitlines()]
    assert [row["name"] for row in cached] == ["byte buffer parsing", "frame decoding"]
    assert json.loads((cache / "p/fuzzers.json").read_text()) == ["fuzz/parse_fuzzer.c"]
    saved = json.loads((root / "results/threat_model/lgs.json").read_text())
    assert saved["source"] == "lg_discovery"
    assert [lg["harness"] for lg in saved["lgs"]] == ["byte_buffer_parsing", "frame_decoding"]
    # The next run sees the cache and is told what is already covered.
    result, pool, _ = _discover(tmp_path / "again", monkeypatch, 1,
                                [lambda srv: srv.submit_lg(None, "x" * 50)])
    assert "byte buffer parsing" in pool.calls[0]["task"]
    # Nothing new is left, so the LGs of earlier runs are explored again.
    assert [item["name"] for item in result["lgs"]] == ["byte buffer parsing"] and result["status"] == "completed"
    assert len((cache / "p/lgs.jsonl").read_text().splitlines()) == 2


@pytest.mark.parametrize("left,limit", [(None, 1800), (43200, 1800), (1000, 400)])
def test_choosing_an_lg_has_the_time_of_every_agent_but_not_all_of_a_short_scan(tmp_path, monkeypatch, left, limit):
    _, pool, _ = _discover(tmp_path, monkeypatch, 1, [submit(lg())], deadline=left and time.monotonic() + left)
    assert pool.calls[0]["time_limit_s"] == pytest.approx(limit, abs=5)


def test_a_session_may_correct_five_rejections(tmp_path, monkeypatch):
    def stubborn(srv):
        bad = lg(entries=("invented_api",))
        answers = [srv.submit_lg(bad) for _ in range(7)]
        assert [a["ok"] for a in answers] == [False] * 7
        assert answers[5]["attempts_left"] == 0 and "no attempts left" in answers[6]["error"]
    def corrected(srv):
        assert not srv.submit_lg(lg(entries=("invented_api",)))["ok"]
        assert srv.submit_lg(lg())["ok"]
    result, pool, _ = _discover(tmp_path, monkeypatch, 1, [stubborn, corrected])
    assert len(pool.calls) == 2 and [item["name"] for item in result["lgs"]] == ["byte buffer parsing"]


def test_the_loop_ends_when_nothing_is_left_or_after_five_empty_rounds(tmp_path, monkeypatch, cache):
    reason = "Every remaining function is an internal helper reached only through parse_bytes."
    result, pool, _ = _discover(tmp_path / "a", monkeypatch, 4, [submit(lg()), lambda srv: srv.submit_lg(None, reason)])
    assert len(pool.calls) == 2 and result["status"] == "completed" and "internal helper" in result["end_reason"]
    (cache / "p/lgs.jsonl").unlink()
    result, pool, _ = _discover(tmp_path / "b", monkeypatch, 3, [lambda srv: None] * 5)
    assert len(pool.calls) == 5 and result["status"] == "incomplete" and not result["harnesses"]


def test_lgs_of_earlier_runs_are_not_explored_again_when_every_agent_failed(tmp_path, monkeypatch, cache):
    _discover(tmp_path / "a", monkeypatch, 1, [submit(lg())])
    result, pool, _ = _discover(tmp_path / "b", monkeypatch, 1, [lambda srv: None] * 5, status="error",
                                error="WARNING: noise\nError: the model is not available\n")
    assert len(pool.calls) == 5 and result["status"] == "incomplete" and not result["harnesses"]
    assert result["end_reason"].endswith("failed: Error: the model is not available")


def test_names_that_turn_into_the_same_directory_get_a_suffix(tmp_path, monkeypatch):
    second = lg(name="byte-buffer parsing!", entries=("decode_frame",), core=())
    result, _, _ = _discover(tmp_path, monkeypatch, 2, [submit(lg(name="byte buffer parsing")), submit(second)])
    assert [h.name for h in result["harnesses"]] == ["byte_buffer_parsing", "byte-buffer_parsing"]
    taken = set()
    assert [threat_model_discovery._directory(n, taken) for n in ("a b", "a b", "a  b")] == ["a_b", "a_b_2", "a_b_3"]


def test_written_lgs_are_kept_as_given_without_a_session(tmp_path, monkeypatch):
    lgs = [{"entry_functions": ["parse_bytes"]}, {"name": "parse_bytes", "entry_functions": ["parse_bytes", "decode_frame"]}]
    result, pool, root = _discover(tmp_path, monkeypatch, 2, [], lgs=lgs)
    assert not pool.calls and result["source"] == "lgs"
    assert [h.name for h in result["harnesses"]] == ["parse_bytes", "parse_bytes_2"]
    assert result["harnesses"][1].entries == ("parse_bytes", "decode_frame")
    saved = json.loads((root / "results/threat_model/lgs.json").read_text())
    assert saved["source"] == "lgs" and [lg["harness"] for lg in saved["lgs"]] == ["parse_bytes", "parse_bytes_2"]


def test_a_refused_choice_is_not_asked_again_and_no_earlier_lg_takes_its_place(tmp_path, monkeypatch, cache):
    lg_discovery.remember("p", lg(), run_id="r1")
    result, pool, _ = _discover(tmp_path, monkeypatch, 2, [lambda srv: None] * 3, status="content_filtered", error="flagged")
    assert len(pool.calls) == 1 and not result["lgs"]
    assert result["status"] == "incomplete" and "flagged" in result["end_reason"]
