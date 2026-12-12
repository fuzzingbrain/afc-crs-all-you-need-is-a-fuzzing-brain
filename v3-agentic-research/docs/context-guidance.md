# Runtime context guidance

Enable with `--set directed.context_guidance=true`. It connects FBv3's
existing analysis, reproduction, and reporting stages to a measured live
corpus. The model remains an external service selected by `--backend`.

The design takes the seed/coverage relation, condition-oriented exploration,
runtime script mutation, and weighted seed selection from
[CtxFuzz](https://0xdkay.me/pub/2026/kim-ase26-ctxfuzz.pdf) and its
[published artifact](https://zenodo.org/records/19248087). FBv3 retains its own
harness review, budget scheduler, source snapshots, independent sanitizer
replay, production reproduction, upstream checks, and report gates.

```mermaid
flowchart LR
  C[Live corpus] --> M[Replay one exact input with LLVM coverage]
  M --> D[Identity-bound evidence database]
  D --> A[Agent: source, call candidates, reach probe]
  A --> B[Condition and prerequisite contexts]
  B --> S[Source-traced Python mutator]
  S --> W[Bounded workspace worker]
  W --> R[Independent sanitizer replay]
  R --> G[New measured coverage]
  G --> C
  R --> T[Existing crash monitor and triage]
  D --> E[Native engine seed weights]
  E --> C
```

| Part | Contract |
| --- | --- |
| `read_seed_cov` | Returns measured input hashes, compact coverage, and the LLVM export path. Query `target="file:line"` for branch counts and source expressions; add a source `call_path` to rank recent inputs toward an uncovered target. |
| `query_call_graph` | Returns indexed function ranges and bounded, source-cited candidate edges. Use `direction="callers"` to trace prerequisites; runtime probes establish actual reachability. |
| `run_target` | Preserves an exact read-only input, full output log, complete runtime identity, and a hashed execution witness. A timeout, changed runtime, or failed launch remains incomplete. |
| `reach_probe` | Runs the debugger and sanitizer on the same retained read-only input. Returns input, complete runtime, executable, log, and witness hashes; an incomplete debugger run remains inconclusive. |
| `submit_context` | Requires a measured seed and real source `file:line` locations. Optional `branch_goal` identifies one measured LLVM expression and its desired true/false side. Checked harness citations may describe the input contract. `parent_context_id` links a blocking prerequisite. |
| `submit_mutator` | Requires `mutate(seed: bytes) -> bytes` and a cited input-to-condition trace. Executes it on the context's measured input first, returning script errors for immediate repair. |
| `report_attempt` | Retains a measured input, source-cited candidate path, covered locations, and remaining blockers. Optional `reach_witnesses` and `execution_witnesses` bind checked debugger or sanitizer records and full logs to that input. `guidance_status(attempt_id=...)` reads the complete record. |
| `guidance_status` | Reads a saved attempt, context, or mutator by ID. Returns its evidence input and checked paths to complete mutator code and dataflow. |
| Worker | Executes scripts in the workspace container, bounds CPU/memory/output, checks the sanitizer target, and measures coverage gains. |
| Engine | libFuzzer uses its custom-mutator hook; AFL++ uses a C shared library or supported Python adapter. Ordinary mutation remains available. |
| Report | A line hit remains distinct from a satisfied condition. Only independently replayed crashes enter the existing finding pipeline. |

The identity binds source content and commit, original harness text, sanitizer,
both binary hashes, and both complete runtime bundles. State lives in `lg/<target>/state/context/<identity>/`.
New source records also include `source_portable_content_sha256`
(`fbv3-source-bytes-v1`) to diagnose copies across filesystems that change
executable permission bits. It binds paths, file bytes, and symlink targets.
The original `source_content_sha256` still governs strict identity checks.
Resume verifies saved input and coverage hashes before restoring it. Full
report exports include the ledger, source-cited contexts, exploration reports, scripts, attempted
inputs, cited execution/debugger records and logs, witnessed native selections, and their available LLVM exports under
`results/context/<target>/`. Exporting an older ledger upgrades the report copy
while preserving the original evidence database.
Version 1 ledgers migrate only when their original identity and both retained
runtime trees match. New runs also check their recorded runtime hashes.
New exact-input measurements and mutation replays verify the executable and
recorded runtime bundle both before and after execution. A changed dependency
remains an infrastructure failure; it cannot add coverage or promote a crash.
Mutation replay also checks the recorded parent input, immutable script, and
executed child input before accepting the result. Preflight and worker execution
read only bounded regular output files and verify the runner's reported size
against the bytes actually retained.
New complete-runtime mutation replays retain a hashed execution witness and
the full sanitizer output, including executions that later fail coverage
measurement. Report publication and restoration check their input, runtime,
mutator identity, exit status, and crash class against the attempt record.
Restoration rebuilds the current feature index during that same verification
pass and obeys the directed-stage deadline. An interrupted copy is discarded;
the previous ledger remains available for another continuation. Live context,
mutator, and attempt reads check their content identities.
Publication and restoration also check mutator trial, gain, failure, and pause
statistics against the retained completed attempts, and recompute claimed
target-line transitions from both measured inputs.

The worker uses bounded slices and aims for `directed.context_wall_share` of
the directed stage's wall time (default `0.1`). Corpus enumeration pauses near
a slice's deadline and resumes the same directory iterator on the next pass,
preserving progress on slow mounted filesystems. Its pending window is capped
at 16,384 inputs; later directory entries advance as measurements make room.
Exact-input LLVM replay uses
one separately capped container per target, pinned to the running workspace image,
so a long corpus export cannot consume the agent's measurement deadline. Its
source and runtime mounts are read-only. Temporary measurement/replay failures retain their inputs
and retry up to three times; they do not count as broken mutator code.
They still count toward dispatch fairness, so a repeatedly failing replay
cannot keep newly submitted mutators from receiving a trial.
`guidance_status` includes recent attempts and infrastructure failures.
Dispatch reads compact mutator counters and reloads the selected, checked
definition before execution. Status responses also bound the scripts they load.
Mutator execution fixes Python's hash seed and records its interpreter version.
Each mutator first tries its context's measured input, including older evidence
outside the recent-seed window, before exploring other eligible seeds.
After one completed code analysis, the first context pass may use a shortened
session while leaving time for worker replay. Pending verification and PoC
work retain priority. Its event records how many contexts and mutators were
actually submitted, including zero-result passes.
The next context pass receives the strongest measured attempt reports from a
bounded recent window. `guidance_status` and `coverage_frontier` expose the
same candidate blockers. Their line facts belong to the cited input; the agent
must recheck the current corpus before treating an earlier blocker as unresolved.
When a mutator pauses after three code failures, the next coverage pass gives
its saved definition and actual errors priority. With periodic exploration
enabled, this repair can resume a stalled frontier after one completed analysis.
Compatible resumed runs can use their verified prior analyses for this turn.
Each failed mutator gets at most one automatic repair pass per directed run;
verification and PoC work keep priority, and the worker must test any replacement.
Corrected scripts record `replaces_mutator_id`. A submitted replacement stops
future repair passes for its predecessor only after the worker changes an input
and independently replays it successfully. Complete-runtime ledgers must also
retain a matching checked execution witness. The original definition and
failures remain in the report. Publication and
restoration verify that replacement provenance names a changed script for the
same context.
Coverage frontiers include bounded untaken-branch coordinates and true/false
sides. Available `source_expression` fields quote the corresponding LLVM byte
range, including individual short-circuit conditions. Long excerpts are marked
incomplete. The older `uncovered_lines` field names region or branch starts; it does
not mean every expression on that source line was unexecuted.
For a context with `branch_goal`, each successful mutation measurement records
the exact branch's parent and child counts. Taking that direction remains
distinct from proving the complete vulnerability condition.
`expanded_coverage` reports macro branches with their actual source files and
compiled expansion IDs, separately from the original function-body totals.
Exact-input branch queries resolve LLVM macro file IDs, retain separate
expansions, and prioritize executed instances when the response is bounded.
Queries at a macro invocation also follow that exact compiled expansion,
including nested macros. Those records include the definition `file` and
`expansion_at` coordinates; their counts and `branch_goal` still identify the
original compiled expression. This lets a condition target remain inside its
indexed caller without confusing two uses of the same header macro.
Version 2 of the exact-input feature summary also counts executed macro
expansions. Before recording new gains, an older ledger rebuilds this index
from its verified LLVM exports; its original measurements remain readable.
Seed scheduling retains compact, merged line ranges and loads complete feature
arrays only when the selected evidence needs them. SQLite projects those line
facts directly; older builds without JSON support use the equivalent Python
path. This preserves uncovered gaps.
Sink, key-condition, and path locations receive weights
8, 4, and 1. Repeated locations use their highest weight, and cited evidence
inputs remain eligible after leaving the recent-seed window. Native libFuzzer retains ordinary mutation for three quarters of
its selections; the remaining quarter may select a measured weighted seed.
The native adapters cache up to 128 immutable seeds within 8 MiB per process.
Their first load checks the complete input against its SHA-256 filename; later
cache hits reuse those checked bytes. The AFL Python adapter checks each load,
and AFL energy publication checks the recorded input identity before updating
the schedule.
Their scheduling code does not add libFuzzer coverage feedback.
The report distinguishes `native_active`, `afl_active`, an available adapter,
and corpus-only cooperation.

This implementation supports FBv3's current C/C++ libFuzzer and AFL++ targets.
Source call candidates retain direct recursive calls and distinguish their
callsites from function definitions. Overload resolution remains conservative.
`queue_condition` saves a necessary condition, indexed function, measured
input, parent context, and recursion depth. Normal agent sessions classify
each path as a locally testable leaf, a prerequisite in an indexed callee,
irrelevant, or blocked. The queue limits depth to 5, children to 8, total
tasks to 256, and attempts per task to 3. Completed analyses and tested
mutators remain accepted across continuation; expired unfinished work can
be retried. Each assigned local-model session finishes when its matching
condition submission commits to the queue and saves its receipt; it does not
spend more turns producing a second report. Verification and PoC tasks retain priority, and condition work
uses the configured model slots and whole-run deadline.

The worker independently measures child inputs against the root's original
LLVM branch goal. A completed queue task means its work was accepted; it
does not prove that the condition is satisfied. Once an exact root branch
changes from untaken to taken, undispatched work for that root is marked
`satisfied`. Active sessions may finish normally, and accepted analyses,
mutators, and observations remain intact. Restoring or exporting that state
requires the original checked branch evidence. A source-line hit does not
retire tasks, and reaching the branch does not prove a vulnerability.
An assigned session's explicit-input `read_seed_cov` also checks the original
branch and returns `condition_observation`; a successful measurement need not
wait for a later mutator execution to retire undispatched work.
These mechanisms do not
establish the CtxFuzz paper's reported effectiveness for FBv3. Acceptance
requires a real blocked caller/callee case,
interrupted continuation, an independently observed parent-branch transition,
and repeated matched comparisons on a harder public target.
Java/Jazzer uses a [separate JaCoCo-backed adapter](jvm.md) with measured
per-input coverage, source-cited mutations, and the same bounded queue.
Its compiled call candidates retain exact method descriptors and callsites.
Java observations record source-line transitions and explicitly leave the
underlying condition unproven. A LibAFL backend is not implemented. It does not implement
formal verification: the [Anthropic/Theorem work](https://www.anthropic.com/research/formal-verification)
establishes a different kind of result under explicit program and environment
assumptions. A passing fuzz campaign is not such a proof.

See [measured results](context-evaluation.md), [configuration](reference.md), [real-container tests](testing.md), and
[pinned discovery cases](local-models.md#check-real-discovery-and-delivery).
