"""Prompts: every role builds, the harness goes in whole, tools match the roles."""

from __future__ import annotations

import re

import pytest

from fbv3.agent import prompts
from fbv3.agent.agents import DEFINED
from fbv3.agent.tools import server

HARNESS = {"fuzz_zlib.c": "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return 0; }"}

DIRECTED_KW = {
    "seed": dict(harness="compress", targets="compress2", description="d"),
    "fp_seed": dict(function_name="f", description="d", controlflow="c", notes="n", evidence="e"),
    "mapper": dict(harness="compress", targets="compress2", description="d", max_functions=12),
    "breaker": dict(harness="compress", targets="compress2", description="d"),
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


def test_the_lg_discovery_prompt_builds():
    system, task = prompts.lg_discoverer(project="zlib", language="c", fuzzers=["fuzz/zlib_fuzzer.c"],
                                         known=[], number=1, wanted=2)
    assert "submit_lg" in system and "zlib" in task and "fuzz/zlib_fuzzer.c" in task


def test_every_role_has_tools_and_every_tool_exists():
    for name, agent in DEFINED.agents.items():
        for step in (*agent.steps.values(), *agent.jvm.values(), *agent.condition.values()):
            assert step.all_tools, name
            for tool in step.all_tools:
                assert tool in server.TOOLS, f"{name} wants an unknown tool {tool}"


def test_roles_only_get_the_tools_they_need():
    """A finder cannot create seeds; only the PoC role can submit a PoC."""
    assert "create_seed" not in DEFINED.tools("finder")
    assert {"run_target", "reach_probe"} <= set(DEFINED.tools("finder"))
    assert "submit_vh" not in DEFINED.tools("verifier")
    assert "submit_poc" not in DEFINED.tools("verifier")
    for role in ("seed", "fp_seed", "breaker"):
        assert "create_seed" in DEFINED.tools(role)


def test_every_tool_is_documented_for_the_agent():
    for name, fn in server.TOOLS.items():
        assert (fn.__doc__ or "").strip(), f"{name} has no docstring; the agent sees it as its description"


@pytest.mark.parametrize("role", sorted(DIRECTED_KW))
def test_every_role_is_told_to_submit_early(role):
    """A live seed session spent 44 exec calls reading and submitted nothing."""
    system, _ = prompts.directed(role, harness_src=HARNESS, target="fuzz", **DIRECTED_KW[role])
    assert "Submit a first answer through your submit tool EARLY" in system
    assert "A session that ends without submitting" in system


def test_a_session_that_ends_with_its_submission_is_told_to_finish_first():
    """A triager was told to submit early and refine; its session ended with that first draft."""
    triager, _ = prompts.triager(project="p", binary="fuzz", evidence={})
    reporter, _ = prompts.reporter(project="p", binary="fuzz", evidence={})
    for system in (triager, reporter):
        assert "ENDS your session" in system and "early" not in system.lower()
    assert '"Reproduction\npending" is not a result' in triager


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
    from fbv3.harness.adversarial_probing.principles import principles_text
    system = principles_text(("address",))
    assert "the FUZZ INPUT controls" in system
    assert "BIO pair" in system and "127.0.0.1" in system
    assert "Never an outside host" in system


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


def test_triage_separates_shipped_exposure_from_formal_maintenance_policy():
    system, _ = prompts.triager(project="p", binary="fuzz", evidence={})
    assert "selected version's shipped public attack" in system
    assert "by itself make a shipped public API unsupported" in system
    assert "honor cited removal, deprecation and" in system
    assert "when a principle stays unknown" in system
