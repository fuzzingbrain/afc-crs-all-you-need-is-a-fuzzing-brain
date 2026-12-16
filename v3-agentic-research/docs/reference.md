# FBv3 workflow and configuration reference

For first-time installation, start with the [quick start](../README.md).

FBv3 investigates C/C++ memory-safety bugs and [Java/JVM defects](jvm.md). It writes the fuzz harness
itself, then hunts bugs through it. Reasoning runs through a subscription CLI
(`claude` / `codex`) or a [locally served model](local-models.md), including
Qwen, Kimi, and MiniMax.

For Windows, macOS, or a fresh Linux machine, start with the
[portable Docker toolbox](portable.md). It includes Python, both agent
CLIs, persistent login/image storage, and the Linux toolchain.
The toolbox automatically selects a smaller resource profile on modest machines;
see [small computers](portable.md#small-computers) for the one-CPU workflow.
The [upstream verification guide](upstream-policy.md) explains Security Proxy
rules, maintainer feedback, and report revision.
See [testing FBv3](testing.md) for the unit, portable, and real-container
checks used before a release.

After installation, the shortest path from a local library to a report is:

```sh
fbv3 --profile auto doctor
fbv3 --profile auto scan /path/to/library --budget 20 --duration 600 -o runs/my-library
fbv3 view runs/my-library --report
fbv3 view runs/my-library --html
```

The directory name becomes the project name; add `--project NAME` or
`--function API_NAME` when you want to choose them. `scan` and `run` accept
the same flags and task files. `--dry-run` prints the resolved task.
New native scans default to `--profile auto`: the active Docker engine's
available memory and CPU count select `small` or `standard`, and the resolved
profile is saved with the task. An explicit task profile or `--profile standard`
preserves the requested configuration, subject to any launcher's stricter resource
ceiling. An unavailable capacity check chooses `small`;
the ordinary preflight still reports any Docker connection failure.
Native source scans detect the harness language from the source tree and the
selected entry's whole-program analysis. Use `--language c` or
`--language c++` to choose it explicitly. The automatic decision is saved in
`results/program/language.json`.
Use `setup --language jvm` and `scan SOURCE --language jvm` for Java/Jazzer.
You can also scan an HTTPS Git repository directly, for example
`fbv3 scan https://github.com/rxi/microtar.git --revision 27076e1b9290e9c7842bb7890a54fcf172406c84 --budget 20`.
Omit `--revision` to use its current default branch. The selected revision is
fetched into the run and frozen before any build starts. Add repeatable
`--submodule PATH=HTTPS_URL` arguments for explicitly selected dependencies;
FBv3 checks out each at the commit pinned by its parent repository. Use an
existing local checkout for private credentials or LFS.
Each completed run also writes `report.html`: an offline, searchable review
page with triage status, upstream disposition, submission gates, and links to
the complete evidence. Open that file in a browser on any supported platform.

Use `fbv3 runs` to find recent runs and `fbv3 watch runs/my-library` to follow
one until it finishes, including the active agent role and elapsed time. Add
`--once` for an immediate status snapshot. Both commands have a `--json` option
for scripts. Use `fbv3 open RUN --live` while a scan runs for a local, automatically
refreshing view of its current activity, agents, coverage, and time budget.
`fbv3 open RUN` selects the saved summary, and `--report` selects the detailed
report. Add `--print` to get its absolute path without starting a browser.
The entry-selection panel explains the chosen public inputs, call paths, API
constraints, source citations, and other ranked candidates. The terminal live
view also identifies the selected entries.
Pause page updates to inspect evidence without interrupting the scan. The live
findings table links each saved report and its relevant upstream discussions.
`watch RUN --live` shows the same operational state in the terminal;
`watch RUN --live --once --json` returns one read-only snapshot.
LLVM function-body branch and region measurements guide coverage-based plans:
reachable functions with unexplored decisions take priority over fully explored
hot helpers. The coverage-frontier tool also identifies untaken source lines
inside functions already reached by the corpus. These are exploration hints;
they do not count as vulnerability evidence.
Newly reached functions move ahead of older analysis tasks, while verification
and reproduction keep priority. If the function limit is already full, a newly
reached function can replace an older finder task that has not started. Active
and completed analyses still count against the configured limit.
A finder counts as complete only after submitting its source-cited assessment.
Partial or missing assessments keep their hypotheses but remain unfinished;
continuation reuses only explicit completions on compatible source and runtime identities.
When measured coverage stalls, every 12 completed finder analyses allow a
coverage agent session of up to 120 seconds, provided enough time remains for follow-up.
Pending verification and PoC work keeps priority. Set
`directed.breaker_finder_interval: 0` to use coverage passes only when the bug
queue is idle; `directed.breaker_slice_s` controls the bounded pass.
After two measured coverage pushes open no new
code, FBv3 pauses that agent lane and keeps baseline fuzzing running. New measured
coverage resumes the lane. Set `directed.breaker_stagnant_rounds: 0` to disable
this pause, or choose another nonnegative round count. Coverage exports for a
target run one at a time to bound memory use on small machines.
Each export selects at most 4,000 saved inputs. New or replaced files receive
priority; the remaining corpus rotates by its last selection so large corpora
do not permanently hide later inputs. Batch replay preserves the largest selected
input's full length. Live status identifies a partial corpus sample or an
unfinished replay, and the measured coverage remains separate from those limits.
Measurements retain a merged LLVM profile for the exact coverage binary, so
corpus rotation or minimization does not erase paths already executed. A rebuilt
binary starts a fresh profile and corpus rotation; incompatible saved profiles
are replaced by a fresh measured replay.
File-local functions with the same name are tracked separately by source file,
including when completed analysis is reused after a continuation.

[Runtime context guidance](context-guidance.md) is opt-in. Add `--set directed.context_guidance=true`
to a scan or continuation. Agents can inspect independently replayed seed
coverage, query source-cited candidate call paths, record a concrete blocking
condition, and submit a bounded Python `mutate(seed: bytes) -> bytes` function.
A separate worker runs each mutation in the target workspace, checks it with
the saved sanitizer binary, and imports inputs that add measured coverage or
produce an independently replayed crash. Reaching a line does not prove the
stated vulnerability condition.

New libFuzzer builds include an optional native seed-selection hook. AFL++
uses a C custom-mutator library built in the target toolchain, with a Python
adapter available when the engine supports it. Existing prebuilt targets still
receive useful inputs through their live corpus. The saved target report says
whether native scheduling actually ran. Exact-input LLVM exports, contexts,
scripts, and attempt results live under `lg/<target>/state/context/`; continuation
reuses them only when the source, harness, and both complete target runtimes match.
New source builds also retain executable-bound compiler logs and recipes under
`results/builds/`; analysis sessions can read the checked paths in
`state/build-evidence.json`. Older prebuilts may have no compiler record.
The normal report archive includes the context ledger and the exact inputs and
LLVM exports used by submitted contexts and mutation attempts under `results/context/`.
`directed.context_wall_share` defaults to `0.1`; increase it when spare compute
should measure more corpus inputs (for example, `--set directed.context_wall_share=0.25`).
`directed.context_seed_batch`, `context_mutator_batch`, `context_slice_s`, and
`context_interval_s` bound the extra work. The feature remains disabled by
default while repeated real-project comparisons are collected.

`watch --compact --json` emits concise status snapshots with counts,
active sessions, target progress and finding decisions, without repeating full
source analysis or report evidence on every refresh. `fbv3 dashboard runs` writes an offline,
searchable index of all saved runs, ready reports, and unanswered maintainer
feedback to `runs/fbv3-dashboard.html`. If an orchestrator was killed or its host
restarted, use `fbv3 recover runs/my-library` before resuming. Recovery refuses
a live scan, stops only verified process groups and containers belonging to
that run, preserves all saved evidence, and writes an incomplete report.
`resume` reuses usable builds and corpus when available. It carries unfinished
hypotheses into independent verification, before new function analysis, and saves
their original records in `results/continuation.json`. A previous verdict or PoC
claim is never treated as proof in the new run. Completed finder analyses are
reused only when the saved source-content fingerprint and complete target runtime
match. New runs record binary, shared-library, and runtime-data hashes before execution.
Older runs compare their retained runtime trees. Use `--set directed.reuse_completed_analysis=false` to analyze those
functions again. The continuation also retains cumulative LLVM coverage when
the source fingerprint and complete coverage runtime are identical. Its next measurement
merges new execution evidence with that saved profile; changed binaries start
fresh. Compatible acknowledged replay history also follows imported inputs,
so short continuations prioritize corpus entries that still need replay.
Changed inputs and interrupted replay attempts are scheduled again. Profile
hashes and origins are recorded in `results/continuation.json`.
If source integration
was interrupted before any build passed, it restarts the original stages from
the saved source and latest build draft. Use `resume RUN --restart` to request
that fresh integration explicitly; all build and instrumentation gates run again.
Interrupted harness repairs also retain their latest source and build recipe,
so a restarted integration can continue from that repair.
The restart reuses a completed architecture analysis only when the exact source
fingerprint, citations, and requested entries still match. Use
`--set analysis.reuse_completed_analysis=false` to request a fresh analysis.
Run `fbv3 collect-crashes runs/my-library --budget 20` to replay the last raw
inputs left by the fuzzers or agent sessions. This command needs Docker but no
model login. It preserves content-addressed inputs, complete replay logs and
the exact runtime in `results/raw-crashes/`; add `--workers 4` for up to four
concurrent replay containers (default 1, maximum 8). Each container retains the
run's resource limits. Input checks and report writes remain ordered. Unfinished
inputs remain pending for the next invocation. A large final crash batch is
retained there as original producer files so shutdown does not consume the
time reserved for triage. The
summary includes these files in its pending count and identifies them as
`unimported` until collection hashes and imports them. Report exports include
and checksum the retained batch. Live progress shows separate import and replay
counts, including the inputs still pending. Follow collection with
`fbv3 triage runs/my-library --budget 20`.
To move or
share a finished report together with every saved reproduction file:

```sh
fbv3 export runs/my-library -o my-library-reports.tar.gz
fbv3 export runs/my-library --finding FINDING_ID -o one-finding.tar.gz
fbv3 verify-bundle my-library-reports.tar.gz
fbv3 view one-finding.tar.gz --report
fbv3 verify-report one-finding.tar.gz
fbv3 export-images one-finding.tar.gz -o image-bundles/my-library
fbv3 import-images image-bundles/my-library
fbv3 history runs/my-library --finding FINDING_ID --diff
fbv3 reproduce my-library-reports.tar.gz --finding FINDING_ID -o reproductions/my-library
fbv3 verify-fix one-finding.tar.gz --patch candidate.diff --budget 20 -o fix-verifications/my-library
fbv3 disclosure runs/my-library FINDING_ID --verification fix-verifications/my-library
fbv3 minimize one-finding.tar.gz --timeout 120 -o minimizations/my-library
fbv3 resume runs/my-library --budget 20 --duration 600 -o runs/my-library-continued
fbv3 unpack my-library-reports.tar.gz -o extracted
```

The archive contains `report.md`, `result.json`, the complete `results/`
directory (including previous triage attempts), and a SHA-256 manifest.
Each finding retains the scripts and complete logs of every saved production
reproduction attempt, including failed attempts and attempts not selected by
the triager. These attempts remain evidence to inspect; they do not count as
independent production verification.
Executable permissions and internal symbolic links are retained. The export
is verified before it is published and never overwrites an existing file.
Keep the original run directory if you also need agent sessions, the SQLite
database, or want to rerun `fbv3 triage`.

Use `export --finding ID` to share one finding with its exact source snapshot,
reproduction files, tool provenance, and associated upstream feedback. The
archive's summary contains only that finding. Add `--include-history` when
the recipient also needs its previous report revisions. Other findings and
the run-wide SARIF report are excluded from a selected export.
`verify-report` checks the saved source/input hashes, original runtime, and
independently reviewed reproducer without starting Docker or an agent.
Use `export --finding ID --require-reportable` to require both intact evidence
and the current upstream submission gates before creating a report package.

Default scans first analyze the whole program: components, supported input
surfaces, public API contracts, build constraints, and existing fuzzers. The
analysis ranks source-cited entry points before integration builds the first
harness. Its source inventory and decisions are retained under `results/program/`.
New rankings also retain a separate `public_contract` with source citations for
each candidate. The analyst must distinguish supported external APIs from
implementation-only helpers that happen to be exported or declared in a header.
An older saved ranking without that evidence is analysed again before automatic
reuse; its original report remains readable.
The integrator can smoke-test each real build and replay individual inputs with
the same resource settings used by the independent harness gate. A successful
compile still requires fresh coverage and entry-reachability checks.
The bounded inventory samples every top-level source module before filling the
remaining slots with build files, public headers, and fuzzing code. Open
`results/program/program.md` for the component map, trust boundaries, existing
targets, and the reasoning behind each ranked entry.
Ranked entries carry source-cited API constraints such as incompatible flags,
ownership rules, and required call order into integration and harness review.
Harness generation can reuse those constraints as its API research when the
source content fingerprint still matches and the citations validate. This also
avoids repeating a full API study just to repair an integrated harness. Set
`harness.reuse_program_analysis=false` to require a fresh researcher session.
Each agent receives its actual session time and turn limits. Tool responses
report the remaining session seconds so short scans can submit useful evidence
before their deadline. The live terminal and page show the same session limit.
Use `fbv3 scan SOURCE --stage analysis --budget 5` to inspect just the entry-point
analysis. `analysis.timeout_s` bounds that stage; the small resource profile
selects at most one target for the later build and fuzzing stages. Explicit
`--function` targets keep their priority.
If automatic analysis cannot produce validated entry points, the scan preserves
its analysis report and stops before integration. Inspect that report and use
`resume` with a larger analysis timeout, or select a concrete public function.
An explicitly selected function or prebuilt target remains available even when
the optional architecture analysis is incomplete.
For these scans, integration and harness review also replay the independent
smoke corpus with the coverage build. A candidate must show that the selected
entry actually executed; unrelated coverage cannot satisfy this check. Build
and harness agents can supply small valid examples for structured formats;
the independent smoke run copies at most 64 inputs and 32 MiB, preserves the
originals, and carries its corpus into the later hunt. The
saved harness-round evidence includes the matched function and execution count.
Successful builds also retain their compiler log, available build recipe, and
harness source hashes beside the runtime bundle. Directed agents receive the
records that match their actual executable; report exports include them under
`results/builds/<target>/`. Older prebuilt targets remain usable, with missing
compiler configuration recorded as unknown. Individual finding packages carry
the matching record beside `runtime/`; `verify-report` checks its hashes.
Debugger probes use the existing analysis image when the project's build image
omits gdb. Each probe retains its full debugger log and distinguishes an
established miss from an unavailable debugger, unresolved breakpoint, or timeout.
Projects that need additional runtime data can emit `<binary>.runtime.json`
in `$OUT`, with `{"format":"fbv3-runtime-v1","files":["share/project-data"]}`.
The named files or directories must remain inside `$OUT`; FBv3 includes them
with the saved binary and report without copying unrelated compiler scratch.
When that integration already proves the selected entry executes, the next
stage sends its existing source and binaries straight to independent harness
review. An accepted draft keeps its tested coverage build. A requested repair
goes through research, generation, and the normal gates; a rejected draft is
retained as evidence and cannot become the fallback fuzz target.
Once integration has produced a usable target, a bounded scan reserves up to
half its remaining time for the hunt and triage. If further harness improvement
runs out of its share, the scan uses the independently checked integration and
records the unfinished improvement as deferred.
The accepted smoke inputs become the initial directed corpus. For directed
windows of ten minutes or less with one agent slot, an existing executed
coverage index and corpus allow function analysis to start immediately.
An unchanged continuation with completed function analyses and freshly measured
coverage also reuses its saved inputs and proceeds directly to unfinished work,
including when its time budget is longer. Set
`directed.planning_mode=model` to always run the seed/mapper preparation, or
`coverage` to request the coverage plan explicitly. Fuzzers keep using any
remaining stage time after new model work no longer fits.

Scans, triage, and `view` end with a terminal findings table. Run
`fbv3 summary RUN_DIR` to print just that summary, or add `--json` for structured
counts and finding rows. The summary shows selected entry points, analysed functions, measured function coverage,
and the saved global corpus size. Agent-generated seed counts remain separate
from corpus inputs imported from the project or produced by the fuzzer. The findings table shows verification results and upstream
status; numbered entries retain complete report paths, issue links, and blocking
reasons. Unfinished runs also show pending verification, PoC, harness, and raw-input
work with copyable continuation commands. Docker displays paths on the host.
`fbv3 summary REPORT.tar.gz` verifies an exported report before showing the same
table offline. Paths use `absolute-archive-path!/member`; add `--html` to unpack
the evidence into a persistent directory and create a linked summary page.
Resolved duplicate or out-of-scope decisions remain visible without appearing
as unfinished confirmation work. New maintainer questions reopen the review queue.
Every generated report also includes an optional `summary.html`; use
`fbv3 summary RUN_DIR --html` to refresh that page
for an older or moved run. Its links remain relative so exported reports can be
moved. `report.html` contains the detailed review.

`minimize` uses the saved libFuzzer runtime and exact image to search for a
smaller crash input. It preserves the original, every candidate and full logs;
`minimized.bin` appears only after three fresh harness replays match the saved
fault. The original reviewed report remains unchanged. A smaller input still
needs its own production verification before it replaces a submission PoC.
Stack-overflow replays compare the repeated, source-located recursion cycle,
because the exact frame where the stack is exhausted can move between runs.
Other crash types retain their exact fault-location and stable-frame checks.

`verify-fix` first rebuilds the original source and requires the independently
reviewed production reproducer to match its saved fault. It applies the supplied
Git patch to a separate source copy, then requires three fresh production builds
and runs to finish without a sanitizer fault. Each run must reach its recorded
execution phase; recreate legacy one-script reproducers before verifying fixes.
Use `--expected-exit-code N` when
the documented behavior is to reject the input with a nonzero status. The command
retains the patch, exact source, build directories, complete logs and a JSON
result. `disclosure --verification DIR` checks that the original source, input,
reviewed reproducer, patch and complete evidence hashes still match, then
attaches the result and all build/replay files to the finding's future exports.
Passing this check does not change the report's upstream fix status;
record the maintainer's confirmation with `disclosure` or `sync-feedback`.

Crashes still receive a pending report and complete harness replay package if
the scan runs out of time or uses `--no-triage`. Their source snapshot, tested
runtime, original input, additional crash variants, and sanitizer output remain
exportable. Run `triage RUN --finding FINDING_ID --budget 20` to finish strict
verification, or `reproduce REPORT --harness` to check the original fault.

It is the merge of two systems we already had:

* **AGF** (harness generation): write a harness for a chosen API entry point,
  check it against the harness quality principles, build it, fix it.
* **FBv2 / directed seed generation**: an LLM maps the reachable code, states
  vulnerability hypotheses, verifies them, and writes a proof of concept, with
  fuzzers running underneath the whole time.

AGF's harness side was a Python pipeline that called a model for the text.
Here it is agents all the way: a researcher reads the API, a generator writes
and *builds and smoke-fuzzes* its own harness through tools, and a reviewer
runs inputs through the candidate before accepting it.

```
analysis    architecture, external inputs, API contracts, and ranked entries
   |
integrate   prepare the project toolchain and source for shared builds
discovery   an agent picks the API entry points worth fuzzing
   |
harness     per-LG source -> shared build -> smoke -> shared coverage build
   |        -> per-LG entry check and review -> repairs or final sanitizer builds
   |
directed    seed agent -> global fuzzer; mapper -> finder -> verifier -> PoC
```

## Quick start (agent mode)

Zero to a bug report on a library FBv3 has never seen. The example below uses
subscription CLIs you are already logged in with. For local inference, follow
the [model setup and compatibility guide](local-models.md). Each step says what
it costs you in time.

**1. FBv3** (Python 3.11+, half a minute):

```sh
git clone https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain.git
cd afc-crs-all-you-need-is-a-fuzzing-brain/v3-agentic-research
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
```

**2. The agent CLIs**, installed and logged in as yourself. FBv3 never handles
a credential -- it runs these as you and strips every API-key variable out of a
session's environment, so neither can fall back to metered billing:

```sh
npm i -g @anthropic-ai/claude-code && claude      # then /login  (Claude Pro/Max)
npm i -g @openai/codex            && codex login  #             (ChatGPT Plus/Pro)
```

The default role configuration uses both CLIs: analysis roles go to `codex`
and reproduction roles to `claude`. A rate-limited role can be retried on the
other available backend. A security refusal stops the entire run immediately.
One alone works too -- see the
bottom of this section.

**3. Docker**, usable without `sudo` (`docker ps` must work). Builds and
fuzzers run in containers, each memory- and CPU-capped. For an OSS-Fuzz
project you also need its image; FBv3 does not pull for you, it prints the
command you need (for a plain source tree, skip this):

```sh
docker pull gcr.io/oss-fuzz/libyaml
```

**4. Check.** This starts no agent and no run -- it verifies the logins, the
images and the paths, and the first time it also builds the small workspace
image the agents' tools run in (a minute or two, once):

```sh
fbv3 check --project libyaml --image gcr.io/oss-fuzz/libyaml
```

```
task libyaml: project libyaml, stages discovery, harness, directed
  targets: (discovery)
  prebuilt: (none)
  [ok ] docker: server 20.10.24+dfsg1
  [ok ] builder image: gcr.io/oss-fuzz/libyaml present
  [ok ] runner image: gcr.io/oss-fuzz/libyaml present
  [ok ] workspace image: fbv3-ws:33a5fef2e2cf
  [ok ] claude login: claude: claude.ai, max plan
  [ok ] codex login: codex: Logged in using ChatGPT
```

Every line must say `ok` before you spend anything. CLI backends remove ambient
API credentials and require a subscription login.

**5. Run it.** One command. An OSS-Fuzz project, about 25 minutes for libyaml:

```sh
fbv3 run --project libyaml --image gcr.io/oss-fuzz/libyaml --language c \
    --discover 1 --duration 900 --sessions 3 -o runs/libyaml
```

Or any C/C++ repository, with no image and no OSS-Fuzz integration at all --
an agent writes the `build.sh` first, so step 3's `docker pull` is not needed.
This is the run that found microtar's stack-buffer-overflow (about 27 minutes,
one session at a time):

```sh
git clone https://github.com/rxi/microtar
fbv3 run --project microtar --src ./microtar --function mtar_read_header \
    --duration 900 -o runs/microtar
```

Either way: an agent picks an API entry point worth fuzzing, writes a harness
for it, builds and smoke-fuzzes it through its own tools, a reviewer runs
inputs through the candidate, and then the bug hunt runs through it. Each
agent's verdict reaches the log as it lands, with a heartbeat once a minute
(the lines below are the message column; each is prefixed with a timestamp and
the module):

```
yaml_parser_load: 0/164 functions, 0 VH (0 open), 0 PoC, 0 crash, 9m00s left
yaml_parser_load: finder yaml_emitter_analyze_scalar -> no bug  (27s, 8 turns, 1/164 functions)
yaml_parser_load: finder yaml_emitter_write_block_scalar_hints -> no bug  (19s, 6 turns, 2/164 functions)
yaml_parser_load: finder yaml_emitter_write_folded_scalar -> 1 hypothesis(es) at 0.25  (29s, 7 turns, 10/164 functions)
```

and when a hypothesis survives, through to the crash:

```
assimp_fuzzer: verifier Assimp::FBX::MeshGeometry::MeshGeometry -> score 1.00, PoC next  (144s, 31 turns)
assimp_fuzzer: poc Assimp::FBX::MeshGeometry::MeshGeometry attempt 1 -> reproduced segv in Assimp::FBX::MeshGeometry::MeshGeometry(...)  (32s, 7 turns)
```

The last line of the hunt says what it spent against what you gave it, which
is how you size the next run:

```
yaml_parser_load: stage done in 473s of the 600s asked (79%); 23/164 functions, 1 VH, 0 PoC, 0 crash
```

Those lines are this format rendering the recorded sessions of two real runs
(libyaml and assimp; the runs themselves predate the format), not a
hand-written example.

**6. Read the report.** It is written by every run, crash or no crash:

```sh
cat runs/libyaml/report.md
```

It names the harness the agent wrote and where its source is, then every
hypothesis the finder raised with the verifier's answer to it -- including the
rejected ones, which say what was examined and why it was set aside -- and
every crash with the input that causes it.

Each reproduced crash also enters triage automatically. A triager checks the
harness's API contract and entry point, traces the root cause, and attempts a
production-CLI or minimal-application reproduction. The orchestrator replays
the submitted reproducer in a fresh container. Only matching independent
reproductions become `confirmed`; other candidates retain their evidence and
an explicit `needs_review`, `harness_issue`, or `not_reproduced` status. A
confirmed fault already recorded through another harness is marked `duplicate`;
its files stay available without increasing the confirmed-bug count.
An interrupted replay, container failure, resource-limit kill, or unfinished
standalone build remains `needs_review`. It does not count as evidence that the
original fault is absent; the logs and input remain available for retry.

The resulting `results/findings/<finding>/report.md` and `issue.md` cover
Summary, Details/Root Cause, PoC, Impact, and Suggested Fix. `vuln.yaml` records
the metadata; `VERIFY.md` records basic and production verification. Run
`./replay.sh` inside a finding directory to replay its original fuzzer, or
`./reproduce.sh` to rebuild its standalone reproducer when one was produced.
Keep the complete `results/` directory: it includes the exact source archive,
image identities, tested binaries, crash inputs, build outputs, and logs.
Nothing is submitted to upstream projects automatically.

Use `--no-triage` to retain raw crash results without agent triage, or configure
`triage.max_rounds`, `triage.reproduce_timeout_s`, `triage.memory_mb`, `triage.cpus`, and
`triage.discoverer` through the task file or `--set`.

Retry unfinished triage without repeating the scan with `fbv3 triage runs/<run>`.
Use `--all` to revisit resolved findings as well. Earlier finding bundles are
moved into `results/history/` before replacement, so their reports and inputs
remain available.

Use a fresh output directory for each run. FBv3 rejects nonempty directories so
an earlier run's findings cannot enter a new report. A run whose discovery,
integration, or harness stage fails to produce its requested targets is marked
`incomplete` and exits with a nonzero status; any findings it did produce remain
in the report.

**On one subscription.** Nothing to do: the preflight sees which CLI is logged
in and moves every role to it, saying which ones moved. Two is a default, not
a requirement -- with both, a role that one backend rate-limits is
retried on the other, and the analysis half runs on a separate plan's quota
from the bug-hunting half. To pin the split by hand anyway:

```sh
fbv3 run --backend claude --set agents.fallback=false --project libyaml ...
```

**The knobs you will reach for first.** Without them you get one entry point, a
30-minute hunt, and strictly serial sessions:

| flag | default | what it does |
| --- | --- | --- |
| `--duration SECONDS` | 1800 | the bug hunt's budget, a ceiling it sizes its sessions to fit |
| `--budget MINUTES` | none | wall-clock limit for the entire scan; partial reports survive expiry |
| `--sessions N` | 1 | agent sessions in flight at once, over the whole run |
| `--discover N` | 1 | how many API entry points to find and write harnesses for |
| `--function FN` | (discover) | fuzz this entry point instead of letting an agent choose |
| `--dry-run` | | print the resolved task and start nothing |

## Install

For native installation, install and log in to at least one supported agent CLI.
FBv3 runs `claude` or `codex` on the subscription it is already logged in with,
and strips every API-key variable out of a
session's environment so neither can quietly fall back to metered billing.

**1. Choose an agent CLI.** Follow its own installation instructions -- they change, and
theirs is the version that is right:

| | install | log in | docs |
| --- | --- | --- | --- |
| Claude Code | `npm i -g @anthropic-ai/claude-code` | `claude` then `/login` | <https://docs.claude.com/en/docs/claude-code/overview> |
| Codex CLI | `npm i -g @openai/codex` | `codex login` | <https://developers.openai.com/codex/cli> |

Use the corresponding subscription. The preflight automatically selects the
available provider when only one is logged in. With both, a role that one
backend rate-limits can be retried on the other. A security refusal stops
the whole operation immediately, including its agents and owned containers.
FBv3 preserves existing evidence, records the provider's response, and returns
a nonzero exit status. It never switches backends or continues baseline fuzzing
after a security refusal. A valid CLI login does not guarantee that the provider
accepts every security-analysis request.
Accounts approved for Daybreak can add `--daybreak` to a scan or resume. FBv3
checks the supported Codex CLI version and explicitly passes the selection to
each Codex session; see [portable Daybreak setup](portable.md#first-run-on-macos-or-linux).
After a role fails before its first turn, the pool prefers the
other available backend for that role for five minutes. It then retries the
configured preference. Set `agents.role_failure_backoff_s=0` to disable this
temporary preference, or `agents.fallback=false` to use only the configured
backend. Every attempted session remains in the run history.

**2. Docker**, with your user able to run it (`docker ps` must work without
`sudo`). Builds and fuzzers run in containers, each memory- and CPU-capped.

**3. FBv3 itself.** Python 3.11+:

```sh
git clone https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain.git
cd afc-crs-all-you-need-is-a-fuzzing-brain/v3-agentic-research
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
```

**4. Check it.** This runs no agent and starts nothing -- it only verifies the
logins, the images and the paths:

```sh
fbv3 check --project libyaml --image gcr.io/oss-fuzz/libyaml
```

```
task libyaml: project libyaml, stages discovery, harness, directed
  targets: (discovery)
  prebuilt: (none)
  [ok ] docker: server 20.10.24+dfsg1
  [ok ] builder image: gcr.io/oss-fuzz/libyaml present
  [ok ] runner image: gcr.io/oss-fuzz/libyaml present
  [ok ] workspace image: fbv3-ws:33a5fef2e2cf
  [ok ] claude login: claude: claude.ai, max plan
  [ok ] codex login: codex: Logged in using ChatGPT
```

If a login line fails, FBv3 stops before spending anything. CLI backends remove
ambient API credentials and require a subscription login.

## One command

```sh
fbv3 run --project libyaml --image gcr.io/oss-fuzz/libyaml --language c \
    --discover 1 --duration 900 --sessions 3 -o runs/libyaml
```

That is the whole run: an agent picks an API entry point worth fuzzing, writes
a harness for it, builds and smoke-fuzzes it through its own tools, a reviewer
runs inputs through the candidate, and then the directed stage hunts bugs
through it for 15 minutes. libyaml builds in 30 seconds, so the run is about
25 minutes end to end.

`--sessions` is how many agent sessions may be in flight at once, over the
whole run; it defaults to **1**, which makes everything strictly serial.

`--duration` is the bug hunt's budget and it is a ceiling: the stage sizes its
own agent sessions to fit inside it and never extends itself. What fits is a
question about the critical path rather than about parallelism, because each
link waits on the one before it -- a verifier has nothing to verify until some
finder submits a hypothesis, and a PoC agent does not know whether to write one
until the verifier has scored it:

```
mapper --> finder --> verifier --> PoC agent
```

When a verifier has already triggered the specific hypothesis, it can identify
that crash by its returned signature. FBv3 independently replays the saved input
and reuses it as the PoC only when the signature matches, saving another agent
session. The resulting crash still goes through the full report triage gates.

Coverage collection also uses the remaining stage budget. libFuzzer coverage
builds replay saved corpus entries in a batch; a slow or crashing input falls
back to bounded individual replay. The collection process has its own timeout
inside the workspace, so an expired Docker client cannot leave it running.
Only completed replay attempts advance the corpus scheduler. Inputs left over
after a time limit or interrupted measurement receive priority next time;
the live status records how many selected inputs were actually replayed.

Sessions in flight shorten the *total*, by letting a finder read function B
while a verifier works on function A's hypothesis, but they cannot start a link
early. On ImageMagick (144k functions) that path measured 390s + 140s + 190s,
so ten minutes closes no chain; on a library of a few thousand lines the same
path is a fraction of that and ten minutes is enough. `fbv3 view --report`
prints each session's duration, which is how you size the next run.

When it finishes:

```sh
cat runs/libyaml/report.md        # written by every run
fbv3 view runs/libyaml            # the counts
fbv3 findings runs/libyaml        # report readiness and saved finding IDs
fbv3 view runs/libyaml --report   # the same report on stdout
fbv3 sarif runs/libyaml -o results.sarif  # verified, reportable findings for CI
```

Every report refresh also writes `results.sarif` using SARIF 2.1.0. It includes
only currently reportable findings, with repository-relative source locations
and stable root-cause fingerprints. `fbv3 sarif RUN --all` also exports pending,
rejected, and already-known findings as review notes. SARIF export does not
upload anything; use your CI platform's normal SARIF upload step.

The report is the point. It names the harness it wrote and where the source
is, then every hypothesis the finder raised with the verifier's answer to it --
including the ones that were rejected, which say what was examined and which
guard upstream makes it unreachable -- and every crash with the input that
causes it.

## Other ways to start it

Any C/C++ repository, nothing but the source tree -- no image, no task file,
no existing fuzz target. An agent writes the `build.sh` too:

```sh
git clone https://github.com/DaveGamble/cJSON
fbv3 run --project cJSON --src ./cJSON --function cJSON_ParseWithLength
```

A function you name, in a project that is already in OSS-Fuzz:

```sh
fbv3 run --project zlib --image gcr.io/oss-fuzz/zlib \
    --function compress2 --describe "the compression entry point" \
    --overlay /src/compress_fuzzer.c --duration 1800
```

A fuzz target that already exists (CyberGym, ARVO, your own build): the
directed stage alone, no harness generation.

```sh
fbv3 run --project binutils \
    --prebuilt  path/to/out  --binary fuzz_disassemble \
    --coverage-build path/to/coverage-out \
    --src       path/to/src  --harness path/to/fuzz_disassemble.c \
    --image     gcr.io/oss-fuzz-base/base-builder@sha256:...   # for llvm-cov/symbolizer
```

Directed analysis requires a working coverage build. If only the runnable
binary is available, explicitly select `--mode baseline`. Source integration
and harness generation repair failed required builds before accepting a target;
they require coverage and every requested sanitizer within the scan budget.
For a prebuilt target without a project image, select the exact image that
compiled it with `--base-image`; FBv3 copies that image's matching LLVM tools.
The libFuzzer input limit automatically includes the largest initial corpus
input, with a 4096-byte minimum. This prevents a large supplied seed from being
silently shortened by the engine's automatic limit. If a later input exceeds
the running limit, FBv3 restarts its own libFuzzer with a larger limit while
keeping the corpus, previous log, and original time budget. Set
`--set directed.libfuzzer_max_len=1048576` to enforce a specific byte limit;
larger saved inputs remain intact and produce a warning.

And the rest:

```sh
fbv3 view runs/<run> --json
fbv3 clean <run id>           # containers a hard crash left behind
fbv3 init ... -f task.json    # the task file those flags describe, to edit
fbv3 run task.json --duration 3600 --set directed.poc_threshold=0.6
fbv3 run --dry-run ...        # print the resolved task and start nothing
```

## Making a plain tree buildable

`build.sh` is where a library becomes fuzzable, and it is the only part of an
OSS-Fuzz project a human has to write. For fresh source scans with selected entries, each logic group
(LG) submits one harness revision. This batching path supports native C and C++
translation units. The JVM runner still builds and validates its Jazzer target
class separately. Language auto-detection selects a supported backend.
A build agent writes the shared project build
and one independent link step per LG. Compatible inputs share one invocation
per sanitizer. Set `harness.max_per_build` (default 8) to bound the group size.
Existing image builds use their own recipe and split conflicting source overlays.

Each executable must match its own source marker and requested binary name.
Smoke, entry coverage and review run independently. A compiler error tied to one
source returns to that LG with its previous code. Unattributed failures trigger
isolated builds. Independent link blocks retain their own exit status and
compiler messages. A shared library failure goes to the build agent. Source
and review repairs reuse a working recipe, then recompile the changed LG and
repeat its gates. Infrastructure and recipe retries use `harness.max_build_retries`
(default 2). The `batch_build` and `batch_result` events identify each attempt,
LG and revision. Explicit saved integration drafts retain their replay workflow.

`compile` runs
the script, which is what puts the sanitizer and coverage flags into `$CFLAGS`
and builds `$LIB_FUZZING_ENGINE` -- so an agent-written script inherits every
OSS-Fuzz convention, and the same script works in a project image when there
is one. The tree is mounted read-only and copied inside the container, so each
build starts clean and nothing it does reaches the host.

The gate has one check beyond the harness gate's, and it decides whether a run
means anything: **a coverage build must contain the project's own functions.**
`llvm-cov` reports only the translation units that were instrumented, so a
script that compiled the library with plain flags -- or linked a system
package -- leaves them absent. That build succeeds, fuzzes fast and finds
nothing, which is indistinguishable from a library with no bugs. When it
happens the agent is sent back with the reason and its own script.

The harness stage then rebuilds through that same `build.sh`, so the API
research, the principles and the reviewer apply to any repository, not only to
projects that are already in OSS-Fuzz.

## What a run leaves behind

```
runs/<name>-<stamp>/
  report.md              the run as a human reads it: harness, every
                         hypothesis with its verdict, every crash
  result.json            the summary (always written: success, crash, Ctrl-C)
  fbv3.sqlite            sessions, harness rounds, VHs, crashes, seeds, coverage
  events.jsonl           the same history as a stream (tail -f it)
  results/
    environment/        exact source archive, resolved image identities, task
    findings/<finding>/ report.md, issue.md, vuln.yaml, VERIFY.md, triage.json
                         crash_input.bin, inputs/, harness/, runtime/, replay.sh
                         reproducer/, production/, reproduce.sh when available
    pocs/<lg>-<sig>.bin  the input that crashed the target
    <lg>-<sig>.md        the sanitizer report + the hypothesis it confirms
  shared/src/            the project source, as the build saw it
  lg/<target>/           one workspace per fuzz target
    out/address|coverage builds; fuzz/<name>/{corpus,crashes,fuzzer.log}
    functions/index.json the function index
    sessions/<role>-<id>/
      system.md prompt.md cmd.json trajectory.jsonl mcp_calls.jsonl result.json
      out/                 what the agent submitted
    report.json coverage/
```

Every agent session is on disk in full: the prompts it got, the command line,
its streamed trajectory, every tool call with its result, and what it
submitted. A run is auditable after the fact without re-running anything.

## The agent roles

| stage | role | does | tools |
| --- | --- | --- | --- |
| discovery | `discoverer` | picks the API entry points worth a harness | `exec`, `submit_targets` |
| harness | `researcher` | the API contract, protocol, input format, pitfalls | `exec`, `submit_report` |
| harness | `harness` | writes, builds, smoke-fuzzes and fixes the harness | `build_harness`, `smoke_test`, `run_harness`, `submit_harness` |
| harness | `reviewer` | checks P1–P5, running inputs through the candidate | `run_target`, `reach_probe`, `submit_review` |
| directed | `seed` | seeds that reach the target logic | `create_seed`, `run_target`, `reach_probe` |
| directed | `mapper` | the ranked list of functions to analyse | `reach_probe`, `submit_functions` |
| directed | `breaker` | one input that reaches uncovered code | `coverage_frontier`, `create_seed` |
| directed | `finder` | hypotheses and a source-cited completion record for one function | `submit_vh`, `submit_assessment` |
| directed | `verifier` | is it real, and can this harness show it | `reach_probe`, `submit_verdict` |
| directed | `poc` | an input that makes the sanitizer report it | `create_poc`, `submit_poc` |
| triage | `triager` | harness validity, root cause, impact, standalone reproduction | `exec`, `verify_reproducer`, `submit_triage` |
| directed | `fp_seed` | seeds around a hypothesis the verifier rejected | `create_seed` |

Roles get only their own tools. Each role's default backend is in
`fbv3/config.py`. When only one subscription is logged in, preflight assigns all
roles to that backend. `--backend` explicitly selects one for every role. On a
rate limit or a session that fails before its first turn, the pool may retry on
the other available subscription. Security refusals end the entire run and
preserve the provider response and existing evidence.

## The harness principles

`fbv3/harness/principles.py` is the single source for the generator's prompt,
the reviewer's prompt and the deterministic checks, so they cannot drift:

* **P1** the harness's own logic is correct (no bugs of its own, no state
  across iterations, no `exit()` on ordinary input, it does not collapse the
  input space);
* **P2** the target's API protocol is followed (init order, ownership, size and
  NUL-termination rules, return values checked);
* **P3** only the public API is used (no internal headers, no `#include` of a
  `.c`, no static functions, no struct internals);
* **P4** the right entry point is driven, with the setup the code path needs,
  and the input actually reaches the target logic;
* **P5** under MemorySanitizer, outputs are checked with
  `__msan_check_mem_is_initialized` (only for an MSan build, and only inside a
  `__has_feature(memory_sanitizer)` guard).

In AGF P3 and P4 were never enforced and the P5 rule contradicted the
generator's prompt. Here each round passes one gate: the static checks, plus an
**independent smoke fuzz the orchestrator runs itself** — never the agent's own
report of it. The gate classifies reachability as `ok` / `slow` / `dead` /
`crash` / `no_run`; `dead` sends the harness back with that finding, and a
crash goes to the reviewer, because it is either a harness bug or a real one.

## Selecting distinct logic groups

Source scans filter LGs before generating harnesses. The first selected name, direct
entry (including an additional entry), or exact ordered processing path wins. For
automatic selection, the runner walks the candidate ranking until it reaches
`discovery.max_targets` or runs out of candidates. Explicit targets keep their
original order and get no automatic replacements. Check
`results/program/selection.json` for the retained groups, skipped functions,
matching group, reason and evidence.

The analyst can supply `logic_core` as an ordered list of substantive processing
symbols. Include distinct parsing and validation steps. Omit common initialization
and cleanup. For older analyses the runner can also recognize a simple
`entry -> parse -> decode` chain. A shared leaf in two different paths alone
does not prove duplication. These decisions are based on the supplied source
analysis. Actual code coverage may overlap.

For a second batch on the same project, add
`--set discovery.lg_baseline=/absolute/path/to/first-run`. A saved
`results/program/selection.json` or a project-specific AGF LG JSONL file also
works. A saved selection includes targets that might later have failed to build.
AGF's `core` lists supporting calls and is excluded from processing-path matches.
Omit the option for independent experiments that intentionally repeat the same
targets. Prebuilt binaries keep their original identities.

## How a harness gets built

A candidate **replaces one fuzz-target source the project's own `build.sh`
already compiles** (its "overlay"): the file is bind-mounted over that path and
the builder image's `compile` runs. No Dockerfile, no image rebuild, one
`docker run` per build, and the harness is linked exactly as the project links
its own fuzzers. A marker is compiled into the source, so a `build.sh` that
quietly ignores the overlay cannot pass as a success.

## The directed stage

Per fuzz target:

* one **global fuzzer** runs during directed exploration. The PoC agent checks
  individual inputs on the target. Successful non-crashing attempts and submitted
  seeds join the global corpus for that LG. Crashes are kept separately for
  independent replay and deduplication. Timeouts and failed probes stay out
  of the live corpus;
* the **function queue** is the mapper's ranked list, then the functions the
  coverage build shows executed, refreshed every few minutes as the breaker and
  the fuzzer opens up new ground. Generated harness source files and standard
  libFuzzer entry points are excluded from this analysis queue;
* **priority**: verify and PoC before new finders, false-positive seeds last,
  so hypotheses in flight finish instead of piling up;
* a hypothesis walks `pending_verify → verifying → rejected | pending_poc →
  generating_poc → poc_generated | poc_failed`; a verifier's explicitly linked,
  independently replayed crash can move directly to `poc_generated`;
* **only the orchestrator can promote a VH**: a PoC agent's claim is checked by
  reproducing its candidates in the runner image through the same monitor as
  the fuzzers. An agent cannot mark its own hypothesis solved.

Without a coverage build (a prebuilt target), the function index falls back to
the binary's own symbols via `nm` + `llvm-symbolizer`, and the mapper's list
drives the queue.

## Sandboxing and the host

Agents reason on the host CLI; everything they *run* happens in a container
from one small image (Ubuntu 24.04 + gdb, python3, ripgrep, binutils) that
sees only the workspace and the read-only source, with `--network none`. The
llvm tools are copied out of the project's builder image, so `llvm-cov` and
`llvm-symbolizer` always match the clang that built the target.

Every container FBv3 starts is cgroup-capped (`memory == memory-swap`, so an
over-budget container is OOM-killed rather than pushing a swapless host into
reclaim) and carries `fbv3.run=<run id>`; a run removes exactly its own
containers, never anything else on a shared host. Every concurrency knob
defaults to **1**.

CLI agent sessions use the selected CLI's subscription login. API-key and endpoint
variables are stripped from each session's environment, each backend is checked
before a run starts, and each Claude session's `init` event is checked again for
its key source. The optional portable `import-login` command transfers only the
selected subscription credential file into the toolbox's private login storage;
these login credentials are excluded from run reports and exports.
The local backend may receive `FBV3_LOCAL_API_KEY` for an existing authenticated
model service. That credential is removed before execution tools are started.

## Verified workflows

The release checks use unchanged, pinned upstream source trees and retain the
complete local evidence. Real regression runs have exercised:

| Project | Workflow checked |
| --- | --- |
| zlib | Real compiler builds, selected-entry coverage, debugger reachability, runtime replay, and container cleanup |
| jsmn | Automatic whole-program analysis and entry selection, independent harness review, directed analysis, restart, and verified report export; separate Codex and Claude runs |
| LibYAML | Source integration and measured parser coverage with one CPU and a 512 MiB nested-job limit |
| pugixml | Automatic C++ selection, API-contract review, harness repair, and directed coverage |
| TinyExpr | Source-to-report scans, continuation of pending hypotheses, evidence export, and independent production replay |
| cJSON | Report transfer, production replay, upstream-fix verification, and input minimization |
| microtar | Upstream issue/PR context, reportability decisions, verified export, and production replay |
| ImageMagick | Source integration, independent harness review, directed analysis, selected-entry coverage in a 1 GiB build container, and verified report export |

These are workflow checks, not a promise that a time-limited scan exhausts a
project or finds a new vulnerability. Actual findings, crash inputs, reports,
source snapshots, and exported images stay in ignored work directories. See
[testing FBv3](testing.md) for repeatable commands and the distinction
between ordinary tests, real-container tests, and paid subscription runs.

## Tests

```sh
python -m pytest            # ordinary tests: no Docker daemon, network, or agent
python -m pytest -m docker  # real build, workspace, runtime and cleanup tests
FBV3_TEST_AGENT_BACKEND=codex python -m pytest -m agent  # opt-in source-to-report test
```

The agent test spends subscription quota and retains its real jsmn run and
verified report archive under `runs/agent-tests/`. See [testing.md](testing.md)
for provider selection, Daybreak, and evidence-directory options.

The docker set needs one OSS-Fuzz project image and covers the machinery an
agent drives: the project's own build compiling a candidate harness, a compile
error keeping the line numbers the agent wrote, an overlay the build ignores
being refused, the workspace container (writable /ws, read-only source, no
network, the tools present), a generator producing inputs inside it, and the
built target running from its runtime bundle.

    FBV3_TEST_IMAGE=gcr.io/oss-fuzz/libpng FBV3_TEST_OVERLAY=/src/libpng_read_fuzzer.cc \
        python -m pytest -m docker

The suite covers what a naive port gets wrong: the finder and verifier
thresholds, the fp-seed branch, the PoC attempt limit, that only a reproduced
crash promotes a VH, that the gate re-runs its own smoke test, that a
submission's claims are checked against the files on disk, that roles get only
their own tools, that the harness source is never truncated into a prompt,
that a libFuzzer timeout is not counted as a bug, and that API credentials do
not reach subscription CLI sessions or execution tools.

## Comparing native fuzzing coverage

Use `fbv3 scan <repo> --compare-baseline` or set `directed.compare_baseline=true`
for a native directed scan. After initial coverage, FBV3 divides the available
fuzzing time between a plain engine run and a directed run. Both start with the
same inputs, target and sanitizer. The control runs first in a separate corpus.
The wall-time budget includes both runs and final coverage measurement. Without
this option, the normal directed window is preserved.

The final summary reports three distinct measurements.

- **Plain fuzzing vs directed** compares complete, isolated replays of the two
  global corpora with the same coverage binary. Relative change divides the net
  difference by the plain result. The percentage-point gap divides it by all
  mapped project functions, branch sides or regions. A zero denominator displays
  `n/a`. An incomplete measurement cannot establish an increase.
- **Agent seed replay** compares other final global inputs with the union of
  their coverage and that of retained agent seeds verified by content hash.
  Mutations of those seeds can also occur in the other inputs. This measures
  direct seed contribution within the final corpus.
- **Breaker coverage history** tracks changes between the last measurement
  before a session and the first measurement started after its submission.
  The engine can keep exploring during this interval. Replay shows how many
  new functions and branch sides the submitted inputs also reached on their own.
  A dash indicates missing replay evidence. The expandable HTML rows show source
  locations. Full records are in `lg/<target>/coverage/breakthroughs.json`.

The trial compares elapsed time. Agent computation, optional PoC workers and
random mutations can differ between modes. Results apply to the given trial.
