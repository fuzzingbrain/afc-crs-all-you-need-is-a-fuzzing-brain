"""Prompts: every role builds, the harness goes in whole, tools match the roles."""

from __future__ import annotations

import re

import pytest

from fbv3 import prompts
from fbv3.tools import server

HARNESS = {"fuzz_zlib.c": "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return 0; }"}

DIRECTED_KW = {
    "seed": dict(lg="compress", targets="compress2", description="d"),
    "fp_seed": dict(function_name="f", description="d", controlflow="c", notes="n", evidence="e"),
    "mapper": dict(lg="compress", targets="compress2", description="d", max_functions=12),
    "breaker": dict(lg="compress", targets="compress2", description="d"),
    "finder": dict(name="deflate", file="/src/deflate.c", start=1, end=99, call_path="a -> b", reason="r"),
    "verifier": dict(function_name="f", function_file="/src/f.c", description="d", controlflow="c",
                     finder_score=0.75, sink_code="memcpy(a,b,n)", sink_line=12),
    "poc": dict(function_name="f", function_file="/src/f.c", description="d", controlflow="c",
                evidence="e", poc_guidance="g", previous=""),
}


@pytest.mark.parametrize("role", sorted(DIRECTED_KW))
def test_every_directed_role_builds_both_prompts(role):
    system, task = prompts.directed(role, harness_src=HARNESS, target="fuzz_zlib", **DIRECTED_KW[role])
    assert system.strip() and task.strip()
    unfilled = re.compile(r"\{[a-z_]+\}")  # a left-over format placeholder, not C braces
    assert not unfilled.search(system)
    assert not unfilled.search(task)
    assert "/ws/out/address/fuzz_zlib" in system


@pytest.mark.parametrize("role", sorted(DIRECTED_KW))
def test_the_harness_source_is_never_truncated(role):
    """A finder that sees half a harness reasons about the wrong input format."""
    big = {"h.c": "// a line\n" * 5000}
    system, _ = prompts.directed(role, harness_src=big, target="fuzz", **DIRECTED_KW[role])
    assert big["h.c"] in system
    assert "..." not in system.split("## Harness source")[1][:200]


def test_a_missing_harness_source_is_stated_not_faked():
    system, _ = prompts.directed("finder", harness_src={}, target="fuzz", **DIRECTED_KW["finder"])
    assert "no harness source is available" in system


def test_an_unknown_role_is_an_error():
    with pytest.raises(ValueError, match="unknown directed role"):
        prompts.directed("hacker", harness_src=HARNESS, target="f")


def test_harness_stage_prompts_build():
    system, task = prompts.lg_discoverer(project="zlib", language="c", fuzzers=["fuzz/zlib_fuzzer.c"],
                                         known=[], number=1, wanted=2)
    assert "submit_lg" in system and "zlib" in task and "fuzz/zlib_fuzzer.c" in task
    system, task = prompts.researcher(project="zlib", function="compress2", description="d",
                                      entries=("compress",))
    assert "submit_report" in system and "compress" in task
    system, task = prompts.harness(project="zlib", function="compress2", description="d",
                                   overlay="/src/x.c", research="REPORT", sanitizers=("address",))
    assert "build_harness" in system and "REPORT" in task and "P4" in system
    assert "revision" not in system  # no feedback rules on the first round
    system, task = prompts.harness(project="zlib", function="compress2", description="d",
                                   previous="the reviewer said no")
    assert "This is a revision" in system and "the reviewer said no" in task
    system, task = prompts.reviewer(project="zlib", function="compress2", description="d", overlay="/src/x.c",
                                    binary="/ws/builds/b1/out/fuzz", code="int x;", notes="n",
                                    findings="[]", gate="smoke ok", round_no=2)
    assert "submit_review" in system and "smoke ok" in system and "int x;" in task


def test_msan_principles_only_appear_for_an_msan_build():
    system, _ = prompts.harness(project="p", function="f", description="d", sanitizers=("address",))
    assert "P5" not in system
    system, _ = prompts.harness(project="p", function="f", description="d", sanitizers=("address", "memory"))
    assert "P5" in system and "__msan_check_mem_is_initialized" in system


def test_every_role_has_tools_and_every_tool_exists():
    from fbv3.config import ROLES

    assert set(prompts.ROLE_TOOLS) == set(ROLES)  # every role can act
    for role, tools in prompts.ROLE_TOOLS.items():
        assert tools, role
        for tool in tools:
            assert tool in server.TOOLS, f"{role} wants an unknown tool {tool}"


def test_roles_only_get_the_tools_they_need():
    """A finder cannot create seeds; only the PoC role can submit a PoC."""
    assert "create_seed" not in prompts.ROLE_TOOLS["finder"]
    assert {"run_target", "reach_probe"} <= set(prompts.ROLE_TOOLS["finder"])
    assert "submit_vh" not in prompts.ROLE_TOOLS["verifier"]
    assert "submit_poc" not in prompts.ROLE_TOOLS["verifier"]
    assert "build_harness" not in prompts.ROLE_TOOLS["reviewer"]
    assert "submit_harness" not in prompts.ROLE_TOOLS["reviewer"]
    for role in ("seed", "fp_seed", "breaker"):
        assert "create_seed" in prompts.ROLE_TOOLS[role]


def test_every_tool_is_documented_for_the_agent():
    for name, fn in server.TOOLS.items():
        assert (fn.__doc__ or "").strip(), f"{name} has no docstring; the agent sees it as its description"


@pytest.mark.parametrize("role", sorted(DIRECTED_KW))
def test_every_role_is_told_to_submit_early(role):
    """A live seed session spent 44 exec calls reading and submitted nothing."""
    system, _ = prompts.directed(role, harness_src=HARNESS, target="fuzz", **DIRECTED_KW[role])
    assert "Submit a first answer through your submit tool EARLY" in system
    assert "A session that ends without submitting" in system


def test_the_harness_roles_are_told_the_same():
    for system, _ in (prompts.harness(project="p", function="f", description="d"),
                      prompts.reviewer(project="p", function="f", description="d", overlay="/src/x.c",
                                       binary="b", code="c", notes="n", findings="[]", gate="g",
                                       round_no=1),
                      prompts.researcher(project="p", function="f", description="d")):
        assert "Submit a first answer" in system


def test_the_breaker_seeds_as_it_goes():
    """A breaker cut off before create_seed has given the fuzzer nothing."""
    system, _ = prompts.directed("breaker", harness_src=HARNESS, target="fuzz",
                                 **DIRECTED_KW["breaker"])
    assert "as soon as it gets closer" in system
    assert "do not save it for the end" in system
    assert "seeded nothing has given the fuzzer nothing" in system


def test_every_role_knows_loopback_is_available():
    system, _ = prompts.directed("seed", harness_src=HARNESS, target="fuzz", **DIRECTED_KW["seed"])
    assert "no outward network, but loopback works" in system
    assert "never an outside host" in system


def test_the_harness_author_is_told_to_build_a_hostile_peer():
    system, _ = prompts.harness(project="p", function="SSL_read", description="a TLS stack")
    assert "give it a HOSTILE one" in system
    assert "BIO pair" in system and "127.0.0.1" in system
    assert "nothing outside the process is involved" in system


def test_the_integrator_knows_the_principles_its_harness_is_judged_by():
    """It writes the first harness, and the same gate applies to it."""
    system, _ = prompts.integrator(project="p", function="f")
    assert all(p in system for p in ("P1", "P2", "P3", "P4")) and "P5" not in system
    msan, _ = prompts.integrator(project="p", function="f", sanitizers=("address", "memory"))
    assert "__msan_check_mem_is_initialized" in msan


def test_triager_uses_bounded_discussion_without_removing_saved_full_text():
    comment = {"url": "https://github.com/o/r/issues/1#issuecomment-2", "body": "selected excerpt",
               "full_body": "complete fetched discussion", "body_truncated": True}
    evidence = {"upstream_lookup": {"candidates": [{"url": "https://github.com/o/r/issues/1", "comments": [comment]}]}}
    system, task = prompts.triager(project="p", binary="fuzz", evidence=evidence)
    assert "selected excerpt" in task and "complete fetched discussion" not in task
    assert "comment permalinks" in system and comment["full_body"] == "complete fetched discussion"


def test_local_triager_can_open_large_upstream_patches_without_overfilling_context():
    import json
    candidates = [{"url": f"https://github.com/o/r/pull/{number}", "title": "Parser repair",
                   "body": "Long issue discussion. " * 1000,
                   "comments": [{"url": f"https://github.com/o/r/pull/{number}#issuecomment-{i}",
                                 "body": "Maintainer discussion. " * 500} for i in range(8)],
                   "pull_request": {"base_sha": "a" * 40, "head_sha": "b" * 40,
                                    "files": [{"filename": file, "patch": "parse_value " * 2000}
                                              for file in ("unrelated.c", "parser.c", "tests.c", "docs.md")]}}
                  for number in range(1, 6)]
    evidence = {"crash": {"top_frames": [["parse_value", "parser.c", 12]]},
                "upstream_evidence_path": "/ws/state/upstream.json", "upstream_lookup": {"candidates": candidates}}
    original = json.dumps(evidence)
    system, task = prompts.triager(project="p", binary="fuzz", evidence=evidence, compact_upstream=True)
    assert len(task) < 16000 and "upstream_evidence_path" in system
    assert all(candidate["url"] in task for candidate in candidates)
    assert '"context_truncated": true' in task and '"context_comments_truncated": true' in task
    assert '"filename": "parser.c"' in task and json.dumps(evidence) == original


def test_crash_audit_separates_shipped_exposure_from_formal_maintenance_policy():
    system, _ = prompts.crash_auditor(project="p", binary="fuzz", evidence={})
    assert "selected version's shipped public attack" in system
    assert "does not by itself make a shipped public API unsupported" in system
    assert "Honor cited removal, deprecation and support restrictions" in system
    assert "actual shipped exposure cannot be established" in system
