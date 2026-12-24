"""The model sessions of the harness stage, the same for every language and backend.

Research and the build recipe are sessions of their own. Everything else about a
harness -- writing, changing, testing and reviewing it -- continues one
conversation; each step brings its own task and tools.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from fbv3.common import constants
from fbv3.agent.agents import DEFINED
from fbv3.common.files import atomic_text
from fbv3.harness.adversarial_probing.checks import attack_text, report_text, requirements_text
from fbv3.harness.build.environment import bases
from fbv3.harness.adversarial_probing.principles import principles_text
from fbv3.harness.build.sources import is_part
from fbv3.agent.pool import ProviderRefusal
from fbv3.agent.session import Conversation

logger = logging.getLogger(__name__)
BASE_CHANGES = 2  # how often one recipe session can start again on another base

ENVIRONMENT = """\
You work through MCP tools. `exec` runs shell commands in a container: /src is the
project source (read-only), /ws is the workspace, and your own writable scratch
directory is the current directory. Read code with rg, grep -n and sed -n 'a,bp';
keep each output small. There is no outward network, but loopback works.
A session that ends without its submit tool accepted has produced nothing.
Submit as soon as the work is complete; a rejection lists what to fix, and you fix
it and submit again in the same session."""

RESEARCH_SYSTEM = """\
You research a library API so that another agent can write a correct fuzz harness
for it. You do not write the harness.

{environment}

For every entry function answer each of these items:
{items}

Collect the evidence in four steps:
1. Read the public headers or public classes: signature and preconditions.
2. Find 2 or 3 real callers and read their source.
3. Read the internal functions the entry depends on.
4. Check the tests and examples.
Start from the core functions and related files you are given and follow their
callers and dependencies.

Each answer has a claim and evidence. Evidence is file:line or file:start-end, at
most 100 lines, relative to /src. If an item demands nothing, the claim says so and
why, and the evidence is the code that shows it. Nothing may be left empty.
Work on one entry function at a time and submit it with submit_api_report as soon as
you have its evidence, before you start on the next one; accepted items are kept. You are done when it reports that nothing is missing."""

HARNESS_SYSTEM = """\
You write, test and improve one fuzz harness until it is worth fuzzing. The
conversation continues across steps; every step tells you what to do now and which
tools you have.

{environment}

## The harness
{writing}
One harness calls all entry functions of its logic group together.

## P1: the harness's own logic
{p1}

## P2: the target API's protocol
{p2}

## Further requirements
{principles}"""

WRITE_TASK = """\
{opening}{feedback}
Write the complete harness now. Before submitting, compare your source with every P1
and P2 item; there is no binary yet, so nothing can be executed. Do not build
anything.
Your draft is the file {draft}; it is kept between sessions. Write it with exec, a long
source in several calls of at most 100 lines each, and compose the code in those calls
instead of planning it in full first. To change an earlier version, edit only the lines
concerned. Further files are optional: put them beside the draft, named
{parts}, and include or use them by that name. Finish with submit_harness_code, which reads the draft; put include
directories, libraries and other build needs in notes."""

TEST_TASK = """\
{opening}{feedback}
Adversarial Probing round {round}. Version {version} of the harness is built.

First run single-point tests. Pick the items your source most likely violates, as many
as are worth it, and attack each with one input. Tools: {tools}. Items that no
execution can decide are decided by reading the source.
{attacks}

What a result means:
- a crash because the harness violates P1 or P2: harness_fault
- no crash, but the target API was not reached: harness_fault (P1.6 is the reverse: a
  too short input must not reach it)
- a crash inside the library on a correct call: library_crash. Do not change the
  harness for it; every crash is reported for triage automatically
- no crash and the target API was reached: passed

Every result is about version {version} as it was built, never about a source you changed or
compiled yourself. When version {version} is wrong, report harness_fault, even if you already know the
fix: you change the source in the next step.

Then, unless the harness is at fault, create seeds with create_seed: some that aim at the
weak points you suspect, and some that are valid and open up basic coverage. The system
fuzzes with them for {seconds} seconds afterwards.
Finish with submit_point_tests."""

REVIEW_TASK = """\
{opening}The system fuzzed version {version} for {seconds} seconds and replayed the corpus on the
coverage build.

{results}

Decide the next step. submit: this harness is finished. change: its source has to change,
because something is wrong or it cannot reach what it should. continue: the harness is
right, but other points deserve testing first. You may read code and run inputs before
deciding; the draft is changed only after you chose change. Never filter inputs to avoid a crash in the library.
Submission threshold: {threshold}
Finish with submit_adversarial_probing_decision."""

BASE_SYSTEM = """\
You are the build agent. Before anything is built, choose the image this project is built,
fuzzed and reproduced in.

{environment}

Look at the project's build files and documentation: which version of the compiler or JDK does
it need to be built and to run? CI configuration, a Dockerfile and the build files' source and target
levels say so. Choose the base that fits; anything else that is missing can be installed later.
Finish with submit_base(base, reason)."""

BASE_AGAIN = """
If this base turns out to be wrong for the project, for example because the project needs another
JDK, do not install around it: call submit_base(base, reason) instead of submit_recipe, and
you start again on the other one. The other bases:
{others}
"""

MOVED = """\
Your commands now run in another container: the image this project was built in. Files you left in
/tmp are gone; everything under /ws is still there.

"""

RECIPE_SYSTEM = """\
You are the build agent. You find out what a project needs installed to be built, and
write the bash recipe that builds it once and links several fuzz harnesses against it.
You do not compile the project or a harness yourself: the system runs the recipe.

You work through MCP tools. `exec` runs shell commands as root in a throwaway container with
network. Its image is the base this project is built on: {base}.
/src is a writable copy of the project source and holds the harness sources too. Nothing you do in
the container is kept; only what you submit counts.
{again}
Work in this order:
1. Look for existing build scripts first: OSS-Fuzz integration (build.sh, Dockerfile,
   fuzz/ or ossfuzz/ directories), then the project's own build system and documentation.
2. Check the environment: which build tools and libraries does the
   project need, and which of them are missing here? If there is a Dockerfile, install what
   it installs. Install what is missing and check that it is there, with commands that
   answer quickly (--version, pkg-config --exists, looking for a header). You may run
   ./configure or cmake to generate the build files, because that finds missing libraries;
   give it a timeout and go on without it if it is slow. Never run make, ninja, mvn, gradle or a
   compiler on the project or a harness.
3. Write the recipe and submit it.

install holds the commands that installed what was missing. The system runs them once on the
clean base, before and without the source, and keeps the result as the project's image: the
recipe, the harnesses and every later step run in it. So it holds every install command
you needed, including apt-get update, and nothing else. Leave it empty when nothing was missing.
Variables set in install are gone later: export PATH and the like in common.

If there is an official way to build, keep its steps for building the project as they are,
including the ones that change the project's configuration, and replace only the part that
builds its own fuzzers. Where a step has to be changed or left out, say in a bash comment at
that place what you changed and why. Write your own only if there is no official way.

{building}

Harness sources are fixed: never rewrite them, and never replace a fuzzer the project
already has. The build has network.
A session that ends without its submit tool accepted has produced nothing. A rejection lists
what to fix; fix it and submit again in the same session.
Finish with submit_recipe(install, common, links); links has one block per harness name."""


class HarnessAgents:
    def __init__(self, task, store, pool, ws, toolchain, *, run_id: str, deadline=None):
        self.task, self.store, self.pool, self.ws, self.toolchain = task, store, pool, ws, toolchain
        self.run_id, self.deadline = run_id, deadline
        from fbv3.discovery.policy import generation_context
        self.policy = generation_context(task, ws.path("src"))

    # -- sessions ------------------------------------------------------------------------

    def _run(self, role, step, system, task, subject, *, tools=(), ctx=None, conversation=None, image=""):
        result = self.pool.run(
            role, scope="harness", system=system, task=task, subject=subject, deadline=self.deadline,
            tools=(*DEFINED.tools(step, self.task.language), *tools),
            session_root=self.ws.path("sessions"), conversation=conversation,
            ctx={"container": self.ws.in_image(image).container, "ws_root": str(self.ws.root), "run_id": self.run_id,
                 "language": self.task.language, "submission_role": step,
                 "probe_memory_mb": self.task.limits.ws_memory_mb, "probe_cpus": self.task.limits.ws_cpus,
                 "probe_pids": self.task.limits.ws_pids, **(ctx or {})})
        if result.status == "content_filtered":
            raise ProviderRefusal(result)
        return result

    @staticmethod
    def _submitted(result, name: str) -> dict | None:
        try:
            return json.loads((Path(result.session_dir) / "out" / name).read_text())
        except (OSError, ValueError):
            return None

    def _until_submitted(self, step, system, task, subject, ctx, *, tools=()) -> dict | None:
        """One piece of work; a session that ends early is continued once instead of repeated."""
        conversation, expected = Conversation(), DEFINED.step(step, self.task.language)
        role = "builder" if step == "builder_base" else step
        for _ in range(2):
            opening = (f"Your last session ended before {expected.submit} was accepted. Its work is above: finish what is "
                       "missing and submit." if conversation.started else task)
            result = self._run(role, step, system, opening, subject, tools=tools, ctx=ctx, conversation=conversation)
            value = self._submitted(result, expected.saves)
            if value is not None:
                return value
            if result.status == "error":  # possibly the saved chat itself
                conversation = Conversation()
                if "container" not in ctx:  # a container of its own does not hold the saved calls
                    task += self._unfinished(result)
        return None

    def _talk(self, harness, report, step, task, *, ctx=None):
        """One more session of the harness's own conversation; a new one when it cannot be continued."""
        conversation, saved = Conversation(**harness.conversation), DEFINED.step(step, self.task.language).saves
        continued = conversation.started
        system = HARNESS_SYSTEM.format(
            environment=ENVIRONMENT, writing=self.toolchain.writing_rules(harness),
            p1=requirements_text("P1", self.task.language), p2=requirements_text("P2", self.task.language),
            principles=principles_text(self.task.harness.sanitizers, self.task.language))
        image, moved = harness.project_image, ""
        if continued and image != harness.conversation_image:
            moved = MOVED
        harness.conversation_image = image
        result = self._run("harness", step, system, moved + task("" if continued else self._opening(harness, report)),
                           harness.name, ctx=ctx, conversation=conversation, image=image)
        value = self._submitted(result, saved)
        if value is None and continued and result.status == "error" and not self.pool.stopped.is_set():
            logger.warning("%s: its conversation could not be continued (%s); starting a new one",
                           harness.name, result.error[:200])
            conversation = Conversation()
            result = self._run("harness", step, system,
                               task(self._opening(harness, report)) + self._unfinished(result),
                               harness.name, ctx=ctx, conversation=conversation, image=image)
            value = self._submitted(result, saved)
        harness.conversation = conversation.to_dict()
        self.store.save_harness(harness)
        return value, result

    def _unfinished(self, result) -> str:
        """What a new chat must know about the one it replaces: its runs are not in this chat."""
        calls = Path(result.session_dir or ".") / "mcp_calls.jsonl"
        if not calls.is_file():
            return ""
        return (f"\n\nAn earlier session worked on this same step and ended early ({result.error[:200]}). Its tool calls "
                f"and their results, one JSON object per line, are in {self.ws.to_container(calls)}. Read them "
                "first and do not repeat what they settle. A crash, hang or failed run recorded there is a finding "
                "you must account for before you submit.")

    def _opening(self, harness, report) -> str:
        lines = [f"Project: {self.task.project} ({self.task.language})", self._group_text(harness), "",
                 "## API research", report_text(report or {}, self.task.language)]
        if (draft := self._draft(harness)).is_file():
            for path in (draft, *self._parts(draft)):
                lines += ["", f"## Current source ({self.ws.to_container(path)})", "```", path.read_text(), "```"]
        return "\n".join(lines) + self.policy + "\n\n"

    def _draft(self, harness) -> Path:
        """The source its writer works on, kept between sessions."""
        return self.ws.path(f"drafts/{harness.name}/{self.toolchain.source_path(harness)}")

    def restore_draft(self, harness, version) -> None:
        draft = self._draft(harness)
        for part in self._parts(draft):
            part.unlink()
        atomic_text(draft, Path(version.source_path).read_text())
        for part in map(Path, version.extra_sources):
            atomic_text(draft.with_name(part.name), part.read_text())

    def _version_context(self, harness, version) -> dict:
        return {**self.toolchain.session_context(harness, version), "version": version.number,
                "draft": self.ws.to_container(self._draft(harness)),
                "version_sources": [self.ws.to_container(path) for path in version.sources]}

    @staticmethod
    def _parts(draft: Path) -> list[Path]:
        return sorted(p for p in draft.parent.iterdir() if is_part(p.name, draft.name))

    @staticmethod
    def _group_text(harness) -> str:
        group = harness.lg
        lines = [f"Logic group: {group.name}", "Entry functions: " + ", ".join(group.entry_functions)]
        if group.core_functions:
            lines.append("Core functions: " + ", ".join(group.core_functions))
        if group.description:
            lines.append("What it covers: " + group.description)
        lines += [f"Related file: /src/{path}: {role}" for path, role in group.related_file_paths.items()]
        return "\n".join(lines)

    # -- the steps ---------------------------------------------------------------------------

    def research(self, harness) -> dict | None:
        system = RESEARCH_SYSTEM.format(environment=ENVIRONMENT, items=requirements_text("P2", self.task.language))
        task = f"Project: {self.task.project} ({self.task.language})\n{self._group_text(harness)}{self.policy}"
        return self._until_submitted("researcher", system, task, harness.name,
                                     {"harness": harness.name, "entry_functions": list(harness.entries)})

    def write(self, harness, report, feedback: str) -> dict | None:
        draft = self._draft(harness)
        draft.parent.mkdir(parents=True, exist_ok=True)
        draft_name = self.ws.to_container(draft)
        code, _ = self._talk(
            harness, report, "harness_writer",
            lambda opening: WRITE_TASK.format(opening=opening, draft=draft_name, parts=draft.stem + "_part_<word> with a source or header suffix",
                                              feedback=feedback + "\n" if feedback else ""),
            ctx={"harness": harness.name, "harness_path": self.toolchain.source_path(harness), "draft": draft_name,
                 "sanitizers": list(self.task.harness.sanitizers)})
        return code

    def point_tests(self, harness, version, report, feedback: str) -> dict:
        tests, result = self._talk(
            harness, report, "harness_tester",
            lambda opening: TEST_TASK.format(
                opening=opening, feedback=feedback + "\n" if feedback else "", round=harness.adversarial_probing_rounds,
                version=version.number, tools=self.toolchain.tool_text(), attacks=attack_text(self.task.language),
                seconds=constants.SMOKE_SECONDS),
            ctx=self._version_context(harness, version))
        return {**(tests or {"harness_fault": False, "tests": None}), "crash_inputs": self._crash_inputs(result)}

    def review(self, harness, version, report, tests, smoke, gaps) -> dict:
        decision, result = self._talk(
            harness, report, "harness_adversarial_probing_review",
            lambda opening: REVIEW_TASK.format(
                opening=opening, version=version.number, seconds=smoke["seconds"],
                results=self._results_text(harness, tests, smoke),
                threshold="met" if not gaps else "NOT met, so submit is not possible: " + "; ".join(gaps)),
            ctx={**self._version_context(harness, version), "submission_gaps": gaps})
        value = decision or {"decision": "continue", "reason": "The last review ended without a decision."}
        return {**value, "crash_inputs": self._crash_inputs(result)}

    def recipe(self, harnesses, previous, feedback: str) -> dict | None:
        """What installs the needs of these harnesses, builds the project and links them, on which base."""
        names, options = [h.name for h in harnesses], bases(self.task)
        base, note = previous["base"] if previous else next(iter(options)), ""
        if not previous and len(options) > 1:
            choice = self._until_submitted(
                "builder_base", BASE_SYSTEM.format(environment=ENVIRONMENT),
                f"Project: {self.task.project} ({self.task.language})\nThe bases:\n{self._listed(options)}",
                "build", {"bases": list(options)})
            if choice is None:
                return None
            base, note = choice["base"], choice["reason"]
        task = json.dumps({
            "project": self.task.project, "language": self.task.language,
            "harnesses": [{"name": h.name, "path": "/src/" + h.versions[-1].path, "binary": h.versions[-1].binary,
                           "output": self.toolchain.link_output(h.versions[-1].binary),
                           "further_files": ["/src/" + name for name in h.versions[-1].paths[1:]],
                           "notes": h.versions[-1].notes} for h in harnesses]}, indent=2, ensure_ascii=False)
        if previous:
            known = {n: block for n, block in previous["links"].items() if n in names}
            task += "\n\nThe recipe so far; keep what works:\n" + json.dumps({**previous, "links": known}, indent=2)
        if feedback:
            task += "\n\nThe last build failed:\n" + feedback[-12000:]
        for _ in range(BASE_CHANGES + 1):
            others = {name: about for name, about in options.items() if name != base}
            system = RECIPE_SYSTEM.format(building=self.toolchain.building_rules(), base=f"{base}, {options[base]}",
                                          again=BASE_AGAIN.format(others=self._listed(others)) if others else "")
            with self.toolchain.trial(harnesses, base) as container:
                value = self._until_submitted(
                    "builder", system, task + (f"\n\nWhy this base was chosen: {note}" if note else ""),
                    "build",
                    {"batch_harnesses": names, "bases": list(others), "container": container, "container_user": "root",
                     "container_workdir": "/src"}, tools=("submit_base",) if others else ())
            if value is None or "common" in value:
                return value and {"base": base, **value}
            base, note = value["base"], value["reason"]
        return None

    @staticmethod
    def _listed(options: dict[str, str]) -> str:
        return "\n".join(f"- {name}: {about}" for name, about in options.items())

    # -- what a review reads --------------------------------------------------------------------

    @staticmethod
    def _crash_inputs(result) -> list[Path]:
        directory = Path(result.session_dir) / "out/crashing" if result.session_dir else None
        return sorted(directory.glob("*.bin")) if directory and directory.is_dir() else []

    def _results_text(self, harness, tests, smoke) -> str:
        cov = smoke["coverage"]
        ran = lambda kind: f"{cov.get(kind + '_covered', 0)}/{cov.get(kind + '_total', 0)}"  # noqa: E731
        lines = [f"Coverage of the project: lines {ran('lines')}, branches {ran('branches')}, functions {ran('functions')}",
                 *(f"Entry function {name}: {'executed' if hit else 'NEVER executed'}"
                   for name, hit in (cov.get("entries") or {}).items()),
                 f"Speed: {smoke.get('exec_s', 0)} exec/s"]
        if cov.get("uncovered"):
            lines.append("Reached functions with code never executed: " + ", ".join(cov["uncovered"]))
        lines += [f"Problem: {text}" for text in (smoke.get("infra"), cov.get("error")) if text]
        lines += ["Single-point tests:", *(f"- {t['item']} {t['result']}: {t['observation']}" for t in tests["tests"])]
        reported = smoke.get("crashes") or []
        crashes = [c for c in reported if not c.get("limit")]
        lines.append(f"Crashing inputs this round: {len(crashes)}, already reported for triage")
        groups: dict[str, list[dict]] = {}
        for crash in crashes:
            groups.setdefault(crash["signature"], []).append(crash)
        lines += [f"- {len(same)}x {same[0]['describe']}, for example {self.ws.to_container(Path(same[0]['artifact']))}"
                  for same in groups.values()]
        for limit in dict.fromkeys(c["limit"] for c in reported if c.get("limit")):
            same = [c for c in reported if c.get("limit") == limit]
            lines.append(f"Inputs that ended in {limit}: {len(same)}, for example {self.ws.to_container(Path(same[0]['artifact']))}. "
                         "They are not triaged: find out whether the harness itself causes this (P1.9, P1.5)")
        verdicts = [t for t in self.store.triages() if t.get("harness") == harness.name and t.get("triage_state") == "complete"]
        if verdicts:
            lines.append("Triage results so far:")
            lines += [f"- version {t.get('version')}: {t['status']}: {str(t.get('reason') or '')[:600]}" for t in verdicts]
        return "\n".join(lines)
