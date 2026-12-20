# Business contracts and test audit

Tests are evidence for a user-visible claim. A green orchestration test with a
scripted builder, model, or sanitizer is useful for a local decision, but it
does not establish that the real compiler, provider, or reproducer works.
Expected outcomes should come from the user's workflow, the selected upstream
version, an external tool's output, or the published verification policy.
Do not populate expected policy checks from the implementation's own constants.

The December 2026 audit started with 56 modules and 830 test functions. Every
module was assigned to a business obligation below; the added acceptance
modules close gaps without discarding useful deterministic boundary tests.
See [testing.md](testing.md) for executable commands and private-evidence rules.
Real Docker test failures and crash-bearing runs are archived outside pytest's
temporary-directory retention, so a later successful test cannot erase the
reproduction material. Interrupting an acceptance command also terminates its
owned CLI process group; an independent subprocess test checks its descendants
and verifies that an unrelated process stays alive.

| Business obligation | Fast regression modules (`test_*.py`) | Independent acceptance evidence |
| --- | --- | --- |
| A user can install, configure, and invoke the same workflow on each supported host. | `config`, `cli`, `commands`, `container_cli`, `resources`, `display`, `portable_launcher`, `open_ui` | Actual Bash and PowerShell argument round trips, including opening host-side reports with Docker stopped; hosted Windows/macOS/Linux jobs; real toolbox image and nested engine; independent installed-wheel file comparison and CLI checks; full toolbox suite with the source package removed. |
| The report identifies the exact selected source, and every LG it explores is supported by that source. | `source`, `provenance_links`, `code_provenance`, `threat_model` | Real Git repositories/worktrees/submodules; pinned upstream jsmn; Git independently verifies the frozen revision and tracked files. |
| An accepted harness compiles, obeys the API contract, and executes the selected entry. | `builder`, `integrate`, `harness_pipeline`, `harness_checks`, `entry_reachability`, `entry_instrumentation_business`, `required_builds_business` | Unchanged pinned zlib builds; driver-only coverage must fail while library coverage independently observes `compress2`; a real coverage compiler error must return to the repair round, with all requested builds retained; real debugger hit/miss; independent LLVM export from the saved binary; separate reviewer in pinned C and C++ source-to-report runs, with public API entry expectations from upstream. |
| Directed work spends its budget productively and preserves actual crash inputs. | `directed_loop`, `coverage_index`, `coverage_source`, `crash_monitor`, `collect_crashes`, `afl_business` | Real libFuzzer execution, measured coverage and corpus; UBSan/MSan/AFL scans and continuations against pinned zlib, with runtime symbols, engine-produced output, and dictionary loading; a kernel event observes AFL opening a late input, then independent hashes check its final saved queue; source-to-report subscription run; real retained crash replay. Scripted clocks remain useful for scheduler edge cases. |
| Context guidance reuses measured evidence, preserves its execution identity, and reports gains without inventing discoveries. | `context_guidance`, `context_cache`, `condition_queue`, `condition_guidance`, `runtime_identity`, `build_evidence`, `real_context_acceptance` | The fixed-input jsmn comparisons retain zero-result passes; unchanged inih r62 independently reproduces its upstream-fixed defect; retained yyjson inputs check exact LLVM branches, macro expansions, runtime identity, restoration, and genuine MSan mutation replay. Recursive work checks source-located call candidates, accepted child work, bounded retries, and the original measured parent goal. The [evaluation](context-evaluation.md) distinguishes blind discovery from targeted acceptance and timing measurements. |
| Provider refusal, timeout, and tool boundaries behave correctly without silently changing authorization or losing evidence. | `pool`, `session`, `prompts`, `tool_server` | Real subprocess-tree tests and separate single-provider acceptance runs. Public CLI scans consume fixed provider refusal events through real subprocesses and Docker workspaces, then independently check the call count and exported result. No test asks a real provider to induce a refusal. Prompt-text checks alone do not prove model behavior. |
| A finding is technically confirmed only when independent evidence supports it. | `triage`, `evidence`, `replay`, `minimize`, `verify_fix`, `findings`, `reporting_contract` | Real retained upstream finding: original harness replay, production rebuild/replay, independent source-cited attacker-control and security-impact review, a smaller input with three matching located sanitizer traces, and three fresh clean executions after an upstream fix. A separately reproduced non-security detector event must retain its actual replay while rejecting unsupported impact claims. Public CLI contract tests remove each mandatory review obligation independently. |
| Existing upstream issues, scope decisions, and maintainer feedback cannot disappear or become a new report by default. | `policy`, `upstream_patches`, `disclosure`, `finding_updates`, `history` | Reviewed external case expectations; known-issue submission hold; exact source and patch hashes. A real public issue is imported through the CLI into a copy of a completed scan; independent author/body expectations, retained history, and rejection of an unverified maintainer rule are checked. HTTP simulations cover rate limits, incomplete searches, changed PR heads, and edited/deleted comments. |
| Another person can inspect, move, verify, and reproduce the delivered report. | `run_and_report`, `terminal_summary`, `summary_ui`, `html_report`, `sarif`, `report_view`, `archive_paths`, `unpack`, `image_transfer`, `compare`, `dashboard` | CLI scan/move/resume/export journey; a private Docker tag is deliberately moved and continuation must still execute the original image; independent standard-library archive hashing; recipient works with only the archive; deliberate transit corruption fails; exported SARIF is checked against the pinned OASIS schema and its required text-column convention. |
| A user can see what a running or interrupted scan is doing. | `progress`, `display`, `browser_ui` | Actual local HTML opened in Chromium; a running phase changes without a web server; refresh can be paused and resumed; desktop and phone layouts remain usable; the final report link works. A slow startup check must produce a heartbeat and release its status thread even when it fails. |
| Interruptions affect only owned work and leave recoverable state. | `store`, `files`, `locks`, `budget`, `cancellation`, `process_tree`, `docker_cleanup`, `recovery`, `continuation` | Actual competing processes, process-tree cancellation, public cancellation and hard-exit recovery of a live zlib scan, a surviving unrelated container, legacy recovery, and continuation after original source/build paths disappear. |
| End-to-end claims remain distinct from isolated unit contracts. | `docker_integration`, `business_acceptance`, `agent_integration`, `real_continuation`, `real_report_acceptance`, `real_report_minimization`, `real_image_transfer`, `real_feedback_acceptance`, `real_security_acceptance`, `real_negative_acceptance` | Real compiler/fuzzer, public CLI subprocesses, Git, LLVM, independent archive reader, actual Docker image save/load, and externally reviewed real-report expectations. |

The audit found that an absent upstream lookup record was previously treated
as a successful empty search. The report contract now requires recorded issue
and pull-request searches for matching terms in the selected repository, or an
explicit manual-search override. Missing, partial, failed, or mismatched
records stay pending. This is checked through the public `findings` and
`summary` commands rather than only through a private predicate.
Those commands also reject string or numeric substitutes for successful
reproductions, blank review explanations, malformed citation lists, and recorded
maintainer questions without a matching resolution. The retained real finding
must continue to pass every technical gate; its existing upstream report is
the sole submission blocker.
Saved review objects with incomplete legacy shapes must also remain inspectable:
the terminal and HTML summaries show the same failed evidence gates as the
finding inspector, rather than crashing or turning a truthy value into a pass.

A second acceptance check runs a genuine zlib executable in an incompatible
musl-only runner. Docker's own exit status establishes the failure. The scan
must stop that target promptly, return an incomplete result, and include its
runtime log in the exported report. A dead fuzzer cannot produce a successful
no-findings result.

The same real-project journey delays Docker workspace startup and fuzzer
startup separately. If either consumes the target budget before the engine
initializes, the public CLI must return an incomplete result, preserve the
source/runtime/corpus, and leave no owned containers behind. A later normal
scan and continuation must still work.

A real ImageMagick continuation also exposed repeated seed/mapper setup when
its budget exceeded ten minutes, despite preserving valid inputs and completed
function analyses. Automatic planning now reuses that work only after source
and binary identity checks and fresh measured execution. Explicit model
planning, missing inputs, and missing execution evidence retain the normal
preparation path.
The audit also replaced an obsolete orchestration test that required AFL to
wait for initial model-generated seeds. The real AFL peer-queue acceptance
establishes that late inputs are consumed, so both engines now begin working
while the model prepares inputs; the scheduling test checks that customer
behavior rather than preserving the old ordering.

MSan must be able to initialize on hosts with high-entropy address randomization.
Runtime containers use the bundled Moby seccomp v0.3.0 allowlist plus the four
Linux `personality` values that add `ADDR_NO_RANDOMIZE`. The real Docker test
checks the syscall result and that seccomp remains enabled; pinned zlib must
then actually initialize libFuzzer under MSan. Standalone replay scripts carry
the same profile and its Apache-2.0 license. No host sysctl change is needed.

The audit itself encountered a full shared disk. The installed-toolbox check
uses a real 32 MiB tmpfs to require a clear refusal to start in an undersized
output filesystem. Existing customer data must remain unchanged, and no model
login, image preparation, or partial run may begin. Filling that dedicated
filesystem also verifies that the kernel's real `ENOSPC` leaves previously
published metadata intact. A running scan monitors its output filesystem and
reserves real blocks for finalization; low space stops owned work and records
an incomplete result. A second bounded-filesystem check consumes space after
the monitor starts, then requires a complete result file to be published. It
also fills the filesystem before reservation creation to exercise that race.
The real hard-kill recovery journey must reclaim the abandoned reserve while
preserving the customer corpus and leaving unrelated containers running.
The ordinary `recover` workflow remains available after an abrupt process or
host failure. A separate unchanged-zlib acceptance replays 96 inputs with only
256 KiB for LLVM profiles and independently checks the executable's count of
97 runs, including the empty input. LLVM online merging avoids retaining one
full profile per corpus input.

A long ImageMagick continuation also produced repeated kernel OOM events in
its 768 MiB fuzzer container. The old RSS cap covered one process even though
libFuzzer fork mode runs a coordinator and workers. The effective RSS budget
now accounts for that process count and keeps container headroom. A follow-up
run exposed ASan's default quarantine exhausting the coordinator's own budget;
the hunt therefore retains a bounded, nonzero quarantine, while independent
reproduction keeps the usual sanitizer settings. The real
continuation must complete with the unchanged target and saved corpus; an
OOM-killed engine still produces an incomplete report with its runtime log.
That completed hunt also exposed a five-second final-coverage window that was
too short for the real ImageMagick mapping. Hunt scheduling now reserves time
based on the measured initial export, within the original stage deadline. A
finished hunt must retain a fresh measured final snapshot in its report.
Its retained LLVM snapshots also show a newly reached `SubstituteString`
while the initial analysis queue was already at its 200-function limit. A
fresh reachable function may now replace an unstarted ordinary finder task;
existing evidence keeps priority, and started/completed analyses retain their
place in the limit. The queue regression checks those customer-visible
obligations independently of heap ordering details.

A retained public Expat denial-of-service case exposed three independent
workflow defects: direct prebuilt runs needed the matching LLVM tools, the
engine's default input cap excluded a legitimate large seed, and a production
stack overflow could exhaust the stack in a different nonrecursive helper.
The unchanged upstream command-line tool and fuzzer establish the expected
failure independently. Acceptance now requires the full input to reach the
engine, the real production replay to match the source-located recursion,
and the independent security review to retain the externally established
availability impact without inventing code execution or data disclosure.
The existing upstream issue must remain linked and held from resubmission.
The same real Expat input is also introduced only after libFuzzer initializes.
The public CLI must enlarge the engine's input limit, retain its previous log,
record the actual crash, and complete without mistaking the owned restart for
a runtime failure. A subprocess lifecycle regression checks that explicit
input caps and the original engine deadline remain binding.

When adding a test, state the customer consequence of failure, identify an
oracle that does not simply repeat the code under test, and choose the least
expensive layer that can establish the claim. Use a real upstream fixture for
build/runtime behavior. Keep genuine findings and their reproduction material
outside Git. A no-crash run can pass a workflow test; it cannot establish that
a target has no vulnerabilities.
