# Context-guidance evaluation

These are FBv3 measurements on unchanged public projects. They are separate
from the results reported by the CtxFuzz paper. Raw runs retain the original
inputs, model trajectories, source and binary identities, coverage exports,
failures, and report evidence.

The [2026-12-11 release acceptance](data/ctxfuzz-release-acceptance-20261211.json)
binds the local deployment at `09681bc` to its installed-package tests, real
recipient reproduction, original comparison runs, report hashes, and live
Qwen4 service. Context guidance remains opt-in while effectiveness comparisons
continue.
The [closing observation](data/ctxfuzz-closure-20261211.json) retained the clean
worktree, deployed image identity, and available model service through the
authorized eight-hour deadline.

| Check | Current result | Limit |
| --- | --- | --- |
| jsmn fixed comparisons | Complete source-to-report workflow; 172/178 branches in the second nine-run comparison. | No demonstrated discovery or coverage advantage. |
| inih r62 | Blind discovery, independent production reproduction, upstream-fix check, and complete recovery of 4,531 retained inputs. | One already-known issue; no new reportable finding. |
| yyjson 0.13.0 | Reader, writer, and JSON Patch exploration; measured runtime mutations, automatic failed-mutator replacement, and [recursive caller/callee continuation](data/yyjson-recursive-delegation-20261212.json) with 19 checked root-branch transitions. | No new crash; targeted branch controls are not blind discoveries. |
| Java/Jazzer | [Unchanged regression acceptance](data/jvm-acceptance-20261211.json) and [ordinary-seed discovery](data/jvm-ordinary-discovery-20261211.json) of json-sanitizer's known defect, with production/fix controls, context mutation, continuation, and report replay. | Blind model effectiveness is still being evaluated. |
| Engines and delivery | Real libFuzzer, AFL++, ASan/MSan, export/restore, and reproduction checks retain source, runtime, input, and execution identities. A bounded recursive condition queue is available for native and JVM targets. | Recursive workflow acceptance passes; its benefit in matched harder-target campaigns remains unproven. LibAFL remains unimplemented. |

The next effectiveness priority is longer matched comparisons of the recursive
scheduler on harder targets. Existing Qwen4 has
real-run evidence; Kimi and MiniMax still need acceptance against actual
user-provided endpoints before making comparable quality claims.

The [2026-12-12 queue control](data/yyjson-condition-queue-20261212.json)
used the unchanged yyjson writer and Qwen4. Its first session saved a leaf
task; a separate continuation accepted the mutation, and independent LLVM
replay observed the original `write_f64_raw_fixed` branch at line 8209 change
from 0 to 1. The two sessions completed 36 requests and generated 30,710
tokens at a measured server decode rate of 169.09 tokens/s. The preceding
invalid control input is retained: it already reached that branch. This
checks continuation and truthful branch accounting, not a discovery advantage.
The [submission-boundary audit](data/condition-submission-efficiency-20261212.json)
found six additional model requests after those two queue tasks were already
accepted: 4,345 generated tokens and 26.46 seconds of model-request time.
Assigned local condition sessions now stop on their checked queue-submission
receipt. The historical accounting is exact; a new matched effectiveness
comparison is still needed.
The [macro-callsite replay](data/yyjson-macro-callsite-20261212.json) then
exposed a query gap in that unchanged writer: LLVM stores `unlikely` branch
counts in nested header expansions. Caller-line queries now recover the exact
compiled instances. Lines 10036 and 10044 retain distinct expansion IDs 47 and
52 and their original 1/0 and 0/1 counts. Independent queries at the macro
definition agree; no source or coverage binary was changed.
The [first delegation acceptance](data/yyjson-delegation-schema-20261212.json)
then measured the original caller branch changing from 0 to 1 on a model-made
input, but timed out after 17 rejected decomposition submissions. The model
put its predicate into `target` and omitted `condition`. The condition tool now
publishes separate, required fields for leaf and callee paths and requires an
exact source location. The failed acceptance remains recorded.
The [repeated real-model acceptance](data/yyjson-recursive-delegation-20261212.json)
then completed all nine tasks, including the indexed call from
`mut_write_root_minify` at line 10034 to `write_str`, its depth-one analysis,
and the interrupted continuation. Independent saved LLVM exports confirm
19 child observations changing the original branch from 0 to 1. All nine
submissions succeeded, with no tool errors or tool calls after acceptance.
The run used 153 model requests and 111,352 generated tokens; it is targeted
workflow acceptance, not blind discovery evidence.
The subsequent real run reached its original branch, then kept dispatching
descendants for the same goal. A [checked live-ledger snapshot](data/condition-root-satisfaction-20261212.json)
retains four completed tasks, one active task, and four pending tasks at that
point. The scheduler now retires those four pending tasks after verifying an
exact root-branch transition; active and accepted work remain intact. Export
and continuation recheck the original LLVM evidence. This proves the avoided
dispatches on that snapshot, not a broader discovery or wall-time advantage.
Those four tasks later consumed 329.97 seconds of actual model-session time
under the frozen old scheduler.
The same control also replays the model's earlier explicit-input coverage
query from the completed first phase. Its exact input already changed the
root branch from 0 to 1. Recording that observation immediately retires both
pending children, survives export and restoration, and avoids waiting for a
second model session to submit and rerun a mutation.
The [native mutator-window review](data/native-mutator-window-20261212.json)
examined 80 retained ledgers and 31 distinct scripts. One productive script
first gained coverage on trial eight; a six-trial cutoff would lose that script
while skipping no recorded follow-up work from never-productive scripts. The
native trial limit therefore stays unchanged rather than inheriting the newer
JVM-specific limit.

## Fixed Qwen4 comparison

On 2026-12-11, FBv3 `e8239b6` ran three repetitions of baseline fuzzing,
agent-guided fuzzing, and runtime context guidance against
[jsmn `25647e6`](https://github.com/zserge/jsmn/commit/25647e692c7906b96ffd2b05ca54c097948e879c).
All nine runs used the same source, reviewed harness, ASan and LLVM binaries,
two initial inputs, one session, 300-second target duration, and eight-minute
whole-run budget. The order rotated between repetitions. The model was
`ggml-org/Qwen4-35B-A3B-GGUF:Q4_K_M`, with 16,384 context tokens, 8,192 maximum
output tokens, and high reasoning effort.

| Arm | Covered branches, out of 178 | Functions analysed | Crashes |
| --- | --- | --- | --- |
| Baseline | 172, 172, 172 | 0, 0, 0 | 0, 0, 0 |
| Agent | 172, 171, 172 | 1, 1, 3 | 0, 0, 0 |
| Context | 172, 171, 172 | 1, 2, 1 | 0, 0, 0 |

The context arm measured live inputs but submitted no contexts or mutators.
This short comparison demonstrates no discovery or coverage benefit. The
[machine-readable results](data/context-ablation-20261211.json) contain every
repetition, its token usage, and the shared source, harness and binary hashes.

A later [source-invariant control](data/jsmn-branch-feasibility-20261211.json)
inspected a retained 172/178-branch run without rebuilding it. All six missing
directions are false sides of short-circuit operands: four initialized-token
checks and two NULL-token checks. The retained compiler commands, original
harness, measured 4 KiB fuzzer limit, and source initialization paths explain
why those sides are unavailable under this run's state and input assumptions.
The exact LLVM counts, source expressions, and hashes are retained. Coverage
still reports 172/178; this bounded source argument is not a formal proof.

A [second nine-run comparison](data/context-scheduler-ablation-20261211.json)
at `922feba` tested the bounded context-session scheduler with the same fixed
source, harness, binaries, inputs, model limits, and per-run budgets. All nine
runs covered 172/178 branches and found no crash. Ordinary agent runs completed
3, 0, and 0 function analyses; context runs completed 0, 1, and 1. One context
run submitted one context and one mutator, which received two real trials and
no measured gain. This records successful delivery in one short run, with no
demonstrated discovery or coverage benefit. The later compiler-evidence,
harness-citation, and exact-expression improvements are outside this frozen
comparison.

The same revision also ran a 600-second, 128K-context arm with a 120-second
breaker ceiling. All four model sessions completed without dropping history;
three function analyses, one context, and one mutator were retained. Ten real
mutation trials added four features to the separately measured input ledger,
and native seed selection was observed. Global coverage remained 172/178,
with no crash. Context size and several time budgets changed together, so this
does not isolate their individual effects. The [session diagnostics](data/context-scheduler-diagnostics-20261211.json)
retain every short-run timeout, incomplete assessment, rejected tool call,
context-pressure event, and the longer arm's result.

## Real-defect check

A separate blind run at FBv3 `dac25e0` found the actual
[inih r62 long-line defect](https://github.com/benhoyt/inih/pull/206).
Independent sanitizer replay, production reproduction, validity review,
security-impact review, and upstream triage agreed on an invalid read in
`ini_parse_stream`. It was correctly held as an already-known issue, with zero
new reportable bugs. Context guidance recorded 37 measured seeds, one context,
one mutator, 11 attempts, and four gains. Those gains do not establish that the
mutator caused the original discovery.
A later [ordinary-seed baseline](data/inih-baseline-discovery-20261211.json)
reused that accepted runtime with six ordinary INI inputs and no model or
context worker. It independently found the same defect and completed in
39.3 seconds. Its newly discovered input also reproduced through the retained
production API program 3/3 times before the upstream fix and exited cleanly
3/3 times after it. The original reproducer rejected the different input;
that failed control is retained alongside the separate copy with updated PoC
bytes and hash. This establishes baseline discoverability, not a matched
comparison of end-to-end model quality.
A frozen serial collection then replayed 3,415 more genuine inih inputs in
3,669 seconds. Content-addressed import reduced the retained total from 4,532
to 4,531; 427 inputs remained pending. It preserved the one known defect and
reported no new finding. The restoration controls retain this exhausted-budget
baseline before the bounded-concurrency follow-up.
The [fixed replay-scaling control](data/inih-replay-scaling-20261211.json)
replayed the same 128 retained crashes in nine rotating runs. All 1,152 replays
preserved their expected exit status and signature. Median time was 75.4 seconds
with one worker, 40.0 with two, and 25.0 with four. The recovery continuation
uses the smallest tested worker count within 5% of the best measured throughput.
The resulting [production recovery](data/inih-crash-recovery-20261211.json)
used four workers and completed the remaining 427 inputs in 210.5 seconds,
including final report regeneration. All 4,531 retained inputs are now replayed;
the result still contains one known defect and zero reportable new findings.
The original blind-scan report remains byte-identical.
A later [restoration control](data/context-resume-controls-20261211.json)
reopened the original context, complete mutation script, dataflow citations,
and all 11 attempts from a verified copy of its ledger. The same controls also
retain a successful real yyjson MSan replay after script-identity validation.
A later read-only check recomputed mutator trial, gain, failure, and pause
statistics in eight completed inih, jsmn, and yyjson ledgers. All matched their
retained attempts, including the older schema without a retry table; every
original database remained byte-identical.
On a genuine 31-input yyjson ledger, rebuilding the feature index during the
required export verification reduced median restore-plus-first-measurement
time from 2.79 s to 1.55 s over three alternating repetitions. Each historical
export was checked once instead of twice, and the new input still added exactly
222 features. The MSan context regression also passed with compact seed selection.
The same real ledger migrated to the complete-runtime identity in 1.55 s;
recording both runtime bundles took 17 ms. The original database remained
unchanged, and the independently measured additional input still added 222 features.
Later execution guards check complete runtimes before and after each new
measurement or mutation replay. Seven alternating measurements of the frozen
old and new guard implementations, using the same retained yyjson files,
reduced median check time from 87.6 to 51.4 ms for the sanitizer runtime and
55.7 to 36.3 ms for coverage. Each file is hashed once per full-tree check;
the recorded identities remain identical. This measures verification cost,
not an end-to-end fuzzing speedup.
A controlled interruption after the first verified export published no partial
ledger; retrying restored all 31 historical inputs in 1.51 s. The real yyjson
MSan context acceptance also passed under the complete-runtime identity.
Six real zlib debugger controls, across libFuzzer and AFL++, separately checked
a reached function, a completed miss, and an unresolved symbol. Their retained
read-only inputs, executable hashes, full logs, and witness records were independently
rehashed; the restoration controls include the archive and initial test failures.
Ordinary target executions also retain immutable input and runtime identities,
full logs, and hashed witness records. Two real zlib controls passed under
libFuzzer and AFL++. A separate unchanged-yyjson control bound a clean target
execution to its measured input, published the cited record and complete log,
and restored them from the context ledger in 2.62 seconds. The original ledger
remained byte-identical. These are evidence-delivery checks, not discoveries.

The identical discovered input and reviewed production reproducer were then
run three times against r62 and three times against the actual fixing commit
[`8e06f6b`](https://github.com/benhoyt/inih/commit/8e06f6b77b5d4471bdc6d85ada81b67d37354a5c).
All original-version runs reproduced the same defect; all fixed-version runs
reached the execution phase and exited cleanly. See the
[recipient acceptance workflow](testing.md) for replaying an exported real
finding and checking its upstream patch.

A first blind yyjson run at
[`6447536`](https://github.com/ibireme/yyjson/commit/6447536015f3d600f3d65323b10976103b337ca7)
increased measured coverage from 112 to 115 of 579 functions and from 657 to
839 of 3,068 branches. It found no crash and produced no runtime mutator.

At FBv3 `eed6b33`, two continuations reused that exact source, harness, runtime,
coverage binary, and retained corpus. Both had a 45-minute whole-run budget and
a 1,800-second directed stage. The Qwen4 run used 128K context, 8,192 maximum
output tokens, high reasoning effort, and no provider fallback.

| Backend | Outcome | New functions analysed | Functions covered | Branches covered | Crashes |
| --- | --- | ---: | --- | --- | ---: |
| Codex | Incomplete: provider refusal | 0 | 119 initially | 910 initially | 0 |
| Qwen4 | Completed | 6 | 119 → 121 / 579 | 915 → 1160 / 3068 | 0 |

Qwen4 completed 144 model requests at 174.95 server-generation tokens/s and
168.16 end-to-end tokens/s. It measured 31 context seeds but submitted no context
or mutator. The Codex interruption prevents a quality comparison, and the
Qwen coverage gain cannot be attributed to runtime context mutation.

The retained Qwen trajectory exposed a separate measurement bottleneck: its
real `read_num_hex` input waited behind corpus coverage export. After the
isolated exact-input replay fix, that unchanged input reached the same function
in 0.887 seconds while the corpus-export lock was held. A separate source-call
profile over all 579 library functions took a median 0.108 seconds, with no
truncation. The [continuation data](data/yyjson-continuation-20261211.json) retain
the unsuccessful provider run, per-run measurements, shared binary hashes, and
both targeted diagnostics.

A [reader follow-up](data/yyjson-reader-followup-20261211.json) at FBv3
`fc56931` repeated the same 1,800-second continuation with the unchanged
source and binaries. All nine Qwen4 sessions completed; six additional
functions were analysed and all six hypotheses were rejected. Coverage rose
from 119 to 121 functions and from 928 to 1,150 branches. The submitted
context mutator completed ten trials, recorded four gains and 19 new measured
features, and produced no crash. Five trials returned unchanged inputs. The
combined implementation changes and continuing native fuzzing prevent an
isolated effectiveness comparison. The verified report archive retains the
exact inputs, mutator, coverage exports, and rejected hypotheses.

A [storage control](data/coverage-storage-performance-20261211.json) replayed
the same 1,328 retained yyjson inputs with disk and tmpfs profile directories;
the complete LLVM exports were byte-identical. A later same-code comparison
used 512 fixed inputs and three alternating repetitions. Moving scratch files
to the container's local directory reduced median export time from 10.44 to
8.83 seconds (15.4%), again with identical selected inputs and LLVM exports.
Selection history and cumulative profiles remain persistent. Profile publication
copies beside the destination before replacing it; a real zlib regression fills
that filesystem and verifies that `ENOSPC` preserves the previous profile.

The same retained input also checks evidence precision. At `yyjson.c:3345`,
the source line executes while one expression's true side remains untaken
(LLVM counts `0 / 3`). Exact-input queries now identify that expression as
`*cur == '+'`, distinct from the neighboring `*cur == '-'` (`1 / 3`), using
the original source bytes and verified export. Attempt ranking selects the later unexecuted location
at line 3366 from its measured candidate path. A further control checked 1,462
macro-expanded branch records at 63 source locations. These are targeted
evidence regressions, not additional discoveries; their inputs and results are
included in the continuation data.

A later exact-branch control changed the sign of one hexadecimal number in
that retained input. The actual mutation worker replayed the unchanged ASan
and LLVM binaries: the selected `*cur == '+'` direction changed from zero to
one execution while its source line was already covered. The context ledger
recorded six additional measured features, no crash, and the exact parent and
child branch counts. Publication and restoration independently rechecked those
counts against the retained exports. This is a targeted branch-feedback test,
not a vulnerability discovery.

A [real Qwen delivery control](data/yyjson-model-branch-control-20261211.json)
then gave the model that same measured input and exact untaken branch. Its
completed session submitted a source-traced mutator; the worker produced a
78-byte child, independently executed it without a sanitizer fault, and
measured the requested branch direction changing from zero to one. It recorded
two new features and preserved the full exact-branch evidence. The target was
supplied, so this establishes model-to-worker delivery rather than discovery.

The retained context submission now passes with checked harness citations and
source locations. Its measured input also remains eligible for native engine
scheduling when deliberately omitted from the recent-seed window. A separate
real-ledger migration increased the historical feature index from 1,621 to
4,369 by including macro expansions. It then reported exactly the 222 new
features independently calculated for the additional measured input. The
index upgrade itself is not counted as a coverage gain.
Among the resulting 32 genuinely measured inputs, path-based seed selection
chooses the real `read_num_hex` input with four covered candidate locations
before the still-uncovered line 3366.
The function frontier also retains 2,924 macro-expanded branch directions
with their actual source files and compiled expansion identities. A check over
all 585 exported functions preserved every prior function-body metric and
took 23 milliseconds. Macro totals are reported separately so earlier coverage
comparisons remain valid.
On the same 32 measured inputs, compact selection evidence reduced retained
Python allocations from 2.52 MiB to 0.56 MiB while preserving every covered
source line. With allocation tracing enabled, median loading and selection
took 34 ms instead of 24 ms. Complete evidence remains available for selected
inputs and exported reports.
A follow-up SQLite projection avoided decoding the unused feature arrays.
On the same 32 inputs, five alternating repetitions reduced median untraced
selection time from 4.53 ms to 3.92 ms; traced peak Python allocations fell
from 648 kB to 617 kB. Both selected inputs and all covered lines were identical.
The restoration controls retain the two code revisions and every measurement.

One of Qwen's rejected low-score hypotheses claimed that a hex reader needed
an extra byte beyond the documented four-byte input padding. A separate public
API probe reused the exact model-generated input, allocated only the documented
minimum, and ran unchanged yyjson under ASan/UBSan three times. LLVM coverage
confirmed all three calls reached `read_num_hex`; all exited cleanly. The public
reader clears the padding before entering that helper. The continuation data
retain the probe source, input, build command, coverage and archive identity.

A [fresh mutable-writer evaluation](data/yyjson-writer-evaluation-20261211.json)
used the same unchanged yyjson revision and fixed Qwen4 model at FBv3 `ce14093`.
The independent reviewer rejected an incorrect floating-point flag shift and
accepted the repaired harness. Replaying one identical input against the two
retained coverage binaries changed `write_f64_raw_fixed` from zero to three
executions. The finished scan covered 183/579 functions and 1,212/3,080
branches, up from 169 and 791. It completed four function analyses and found
no crash. Its one submitted runtime mutator failed three times on an attempted
assignment to immutable `bytes`; it contributed no measured gain.
The new submission preflight rejects that exact script immediately. Changing
only the header to `bytearray` passed preflight and the actual sanitizer/LLVM
worker, adding one measured feature without a crash.

A [real Qwen repair control](data/yyjson-model-mutator-repair-20261211.json)
reloaded that exact failed mutator and its measured context. The completed
model session submitted a replacement; three independent worker executions
finished cleanly, recording four new features and one newly reached target
line across the three inputs. The original failed script remains paused in
the ledger. This control explicitly supplied the failure to the model;
automatic repair through the public continuation workflow is measured separately.

The [public resume control](data/yyjson-writer-auto-repair-20261211.json)
at `b3ab61d` selected the saved failure automatically. Qwen submitted a changed
script with explicit replacement provenance; all six independently witnessed
replacement executions exited cleanly, and one added a coverage feature.
The original three failures remain in the delivered report. The full run
completed three new analyses, reused four prior analyses, increased measured
branches from 1,231 to 1,254/3,080, and found no crash. Its report archive passed
integrity verification. The branch increase includes ordinary fuzzing and the
other submitted mutator; it is not attributed entirely to the repair.

The [repeat after resume scheduling and witness checks](data/yyjson-writer-auto-repair-v2-20261211.json)
at `32cdd6d` immediately reused the same four completed analyses and dispatched
the repair. Both model sessions completed in a 619-second end-to-end run.
The explicitly linked replacement made six changed, clean, independently
witnessed executions, with three gains, 65 new ledger features, and one newly
reached target line. Whole-run branch coverage ended at 1,256/3,080, with no
crash. Different model trajectories and session counts prevent interpreting
the shorter elapsed time as an isolated speedup.

The [longer writer continuation](data/yyjson-writer-followup-20261211.json)
at `5b022dd` reused the first repaired run's source, binaries, corpus, and seven
completed analyses. All five Qwen sessions completed, four more functions were
analysed, and branches increased from 1,254 to 1,266/3,080. The delivered ledger
contained three contexts, four mutators, 64 attempts, 23 gains, and 56 retained
sanitizer execution witnesses. Its 142 requests generated 123,737 tokens at
139.27 server-generation tokens/s and 132.02 end-to-end tokens/s. No new crash
or reportable finding was produced; the exported report passed verification.

A [fresh JSON Patch API scan](data/yyjson-json-patch-evaluation-20261211.json)
at `5b022dd` selected public `yyjson_patch` without supplying a defect or
crashing input. Qwen analysed the unchanged source, built and independently
reviewed `patch_target`, and completed all six model sessions. The directed
stage analysed two functions; measured coverage rose from 139 to 157/579
functions and from 664 to 980/3,070 branches. One context and one mutator
received five real trials, with no measured mutation gain or crash. Native
selection and six sanitizer execution witnesses survived export. The complete
run took 1,067 seconds and its 85 requests generated 77,761 tokens at 147.92
server-generation tokens/s. This adds a different public API to the evidence;
it does not establish a discovery advantage over ordinary fuzzing.
The [verified continuation](data/yyjson-json-patch-followup-20261211.json)
reused those unchanged binaries and two completed analyses. Its two model
sessions completed, one more function was analysed, and measured coverage
rose from 161 to 164/579 functions and from 1,036 to 1,076/3,070 branches.
The delivered ledger retained two active mutators, 23 attempts, three gains,
21 sanitizer execution witnesses, and observed native seed selection. No crash
or reportable finding was produced. The 606-second run generated 38,013 tokens
at 146.42 server-generation tokens/s; its report archive passed verification.

A [targeted caller/callee control](data/yyjson-nested-context-control-20261211.json)
at `dd2ff51` gave Qwen an untaken expression in `f64_bin_to_dec_fast` and the
unchanged writer harness. It retained the caller's formatting condition,
created a child context for the minimum-normal double boundary, and submitted
a traced mutator. Independent execution changed the selected false-branch
count from zero to two, added 16 measured features, and exited cleanly under
ASan. A separate boundary-value input, measured only after the model session,
also took that branch. The result demonstrates nested-context delivery on this
real target; it does not measure blind discovery or the paper's full recursive
orchestrator.

A [source-call regression](data/yyjson-recursive-call-control-20261211.json)
on that same retained yyjson tree and LLVM function index exposed two omitted
direct recursive calls in `unsafe_yyjson_mut_equals`, at lines 3043 and 3058.
FBv3 `0fb0e3a` retains both source-cited candidates. This improves path analysis;
it does not establish their runtime reachability.

The same writer trajectory overstated a negative test's precision range.
It had executed 3,988 random finite doubles at six precisions. An independent
control retained that exact JSON body and ran all 15 precisions on the accepted
binary. Every run exited cleanly; LLVM also confirmed the fixed formatter was
executed. This bounds the reported experiment and does not establish safety
for all floating-point inputs.

A separate MSan compatibility check used yyjson's unchanged upstream fuzzer
at the parent and fixing commits of
[OSS-Fuzz 498706935](https://github.com/ibireme/yyjson/commit/1e4b0d830506d99fd94d364613538fbcb72bde35).
The upstream JSON5 input `0.e42` reproduced an uninitialized read three times
before the fix and exited cleanly three times after it. An agentless FBv3 scan
preserved one distinct crash and exported a verified report bundle. A targeted
context mutator independently reproduced the same fault from `0.e12`.
This validates MSan execution and evidence delivery; the supplied-input
experiment is not a blind discovery. The
[regression data](data/yyjson-msan-regression-20261211.json) also retain the
earlier nonreproducing input and acceptance-check failures.

A subsequent [ordinary-seed discovery control](data/yyjson-msan-discovery-20261211.json)
at `eaabff4` started the same vulnerable MSan binary from six ordinary valid
JSON inputs. Without agent sessions or context mutation, it independently
found `0.E44` and preserved the same `read_num` uninitialized-read signature.
The actual discovered input reproduced 3/3 times on the retained vulnerable
binary and exited cleanly 3/3 times on the fixing revision. The scan completed
in 123.6 seconds and exported a verified bundle. Its comparison wrapper first
failed because copying the source to a Windows-mounted filesystem changed
executable permission bits. An independent comparison found identical bytes,
paths, and links across all 934 entries; both exact hashes and the failure are
retained.
The same data also retain a real MSan worker pass after input/script integrity
checks were added.

[Strict Qwen triage](data/yyjson-msan-triage-20261211.json) of the discovered
`0.E44` finished in 579 seconds. All four review sessions completed. Stable
replay passed 3/3, and a separately built production application reproduced
the defect through the public `yyjson_read` API. Security review classified
it as `out_of_scope`: the retained plain GCC/Clang builds returned the correct
value, so the evidence establishes a real undefined-behavior defect without
a demonstrated production security consequence. The verified report keeps
the reproducer and review evidence; reportable new vulnerabilities remain zero.
A separate [plain-production control](data/yyjson-msan-plain-production-control-20261211.json)
rebuilt the unchanged delivered application with five GCC optimization levels
and three Clang levels. All 40 executions, including the discovered input,
exponent variants, malformed input, and an ordinary number, returned their
expected values and exit codes. This independently checks the review's concrete
observations; it does not prove that every compiler or application is safe.
The unchanged delivered reproducer also passed a separate
[production fix control](data/yyjson-msan-production-fix-control-20261211.json):
the discovered `0.E44` input reproduced the same defect in all three builds of
the vulnerable revision and exited cleanly in all three builds of the actual
upstream fix. The original report, input, and reproducer hashes remained intact.

A [source-identity performance control](data/source-fingerprint-performance-20261211.json)
compared three alternating pairs on the unchanged Linux and Windows-mounted
yyjson copies. Using one metadata lookup per tree entry preserved both exact
and portable hashes. Median Windows-mounted fingerprint time fell from
19.79 to 10.60 seconds (46.5%); the Linux copy changed from 60.0 to 53.8 ms.
This measures source-provenance work, not fuzzing throughput.

The [complete source-snapshot control](data/source-snapshot-performance-20261211.json)
then made six real copies of the unchanged Windows-mounted yyjson checkout,
including its portable Git metadata. All copies retained the exact source hash
and revision. Across three alternating pairs, reusing one metadata lookup per
entry reduced median snapshot time from 83.25 to 57.47 seconds.

A [same-input coverage replay control](data/coverage-batch-initialization-20261211.json)
then compared three alternating pairs over 4,000 retained yyjson inputs on the
Windows-mounted corpus, with one CPU and the same 300-second replay allowance.
The original 10-second batch cap expired in all three runs and fell back to
individual replay. Median elapsed time was 300.8 seconds; only 3,460–3,679
inputs completed. With the initialization cap raised to 30 seconds, all three
runs replayed all 4,000 inputs, produced identical coverage exports, and finished
in 19.3 seconds at the median. This improves replay completeness as well as
latency; the old partial exports are retained in the comparison.

The [live-corpus sampling control](data/corpus-sampling-performance-20261211.json)
used the same closed 6,372-file yyjson corpus, with 2,124 inputs already measured
and 608 exhausted retries. Three alternating pairs selected the same 3,640
inputs in the same order. One metadata lookup per entry reduced median sampling
and input-reading time from 95.0 to 24.2 seconds. This control hashes the actual
selected bytes in place of LLVM replay, so it measures corpus-management cost.
The subsequent [real-directory continuation check](data/corpus-scan-resume-control-20261211.json)
visited those 6,372 entries exactly once through one directory iterator. With
a deliberately short enumeration allowance, 24 slices retained 48 selected
inputs; the longest slice was 0.289 seconds. This validates bounded progress
through the actual mounted corpus, not fuzzing throughput.

The separate [live-progress count control](data/corpus-count-performance-20261211.json)
used that same closed corpus. Across three alternating pairs, both implementations
returned exactly 6,372; median directory-count time fell from 35.43 seconds to
0.031 seconds. This measures the progress sampler's filesystem work.

The [mutation-witness acceptance](data/mutation-execution-witness-20261211.json)
at `e655e8a` then passed both a real clean zlib/AFL replay and the unchanged
yyjson/MSan crashing replay. Both paths retained full sanitizer execution
records, and report publication checked those records against the actual
mutation attempts. The two tests passed in 23.4 seconds.

A [full real-container regression](data/container-compatibility-20261211.json)
at `78498b9` completed with 46 tests passed and five skipped in 21.6 minutes.
The frozen run covers the available Docker acceptance suite, including actual
public-project builds and retained runtime evidence. Later changes have their
own targeted checks; this result does not claim they were included in that run.
The [repeat on the deployed runtime](data/container-compatibility-v2-20261211.json)
at `5b022dd` passed 47 real-container tests, with five skipped, in 23.9 minutes.
Its 37 completed temporary workspaces were archived and hashed individually;
crash evidence and the exact regression procedure remain available separately.
The later [AFL++ context regressions](data/afl-context-compatibility-20261211.json)
passed on `f83815c` and `b3ab61d`, including the native selection path and actual
exact-input worker. The latter run uses the implementation after replacement
provenance, bounded mutator output, and resumable corpus enumeration were added.

A [real debugger publication control](data/yyjson-reach-publication-20261211.json)
replayed the saved 77-byte yyjson input, reached `read_num_hex`, and preserved
the debugger record through a cited exploration attempt, export, and context
restore. The original evidence database was unchanged. The record establishes
function reachability; the complete vulnerability condition remains unproven.
A subsequent [source-build and MSan acceptance](data/post-context-acceptance-20261211.json)
on `dd2ff51` passed both real-container tests in 57.2 seconds. The unchanged
known-defect yyjson target produced its expected MSan signature through an
independently replayed context mutation and retained the execution witness.
The [compact-dispatch acceptance](data/mutator-dispatch-acceptance-20261211.json)
on `32cdd6d` subsequently passed three real AFL++ and MSan tests in 41.1 seconds,
including exact-input replay, native selection, and the same unchanged MSan
defect. The crashing mutation retained its matching execution witness.

The [portable and browser regressions](data/portable-regressions-20261211.json)
retain an initial run with nine failures caused by inherited `small` resource
settings. Repeating the complete suite at `b100d4e` with those overrides cleared
passed 1,630 tests, with 27 skipped; all four real-browser checks also passed.
Ordinary tests now isolate those inherited settings, while real Docker and
model acceptance keeps the configured resource ceilings.
The [installed-toolbox acceptance](data/toolbox-deployment-20261211.json)
retains a first failure caused by a test using a removed checkout path. After
fixing that test, the actual installed wheel passed all 1,630 ordinary tests
on Python 3.11; 35 were skipped. The image at `5b022dd` was then assigned
to `fbv3-toolbox:local`, its code fingerprint matched the source, and it reached
the existing Qwen4 service. The previous local image is retained as
`fbv3-toolbox:pre-ctxfuzz-20261211`.
An [actual installed-model round trip](data/toolbox-qwen-roundtrip-20261211.json)
then passed with 131,072 context tokens and the same high-reasoning adapter:
the streamed function call, random tool result, and final reply all verified.
The [public native doctor](data/native-doctor-acceptance-20261211.json) also
passed every check with the small profile, including the real ASan/libFuzzer
compile/run and the existing Qwen4 streaming round trip.
The [installed recipient check](data/installed-recipient-acceptance-20261211.json)
then delivered the real inih report to a read-only, network-disabled toolbox
with no Docker socket. Archive and finding integrity passed; requiring a new
reportable issue correctly returned exit code 2 with only `new_upstream_issue`
blocking submission. The initial acceptance script expected exit code 1;
that failed assertion and the corrected check are retained.
A subsequent [installed-toolbox reproduction](data/installed-recipient-replay-20261211.json)
rebuilt the reviewed production reproducer from that exact report and matched
the saved inih fault. `verify-fix` then reproduced its unpatched baseline and
completed three clean executions with the independently retained upstream
patch. The original reproduction and patch check took 140 and 206 seconds,
including extraction of the 8,075-entry report on the Windows-mounted drive.
After the isolated directory-creation optimization, the
[candidate at `09681bc`](data/toolbox-extraction-acceptance-20261211.json)
again passed all 1,630 installed-package tests, with 35 skipped.
Its [real recipient replay](data/installed-recipient-replay-v2-20261211.json)
reproduced the same fault and passed all three upstream-patch executions.
Native Linux output storage reduced this acceptance's extraction overhead;
those timings do not isolate the code change. The evidence archive contains
8,509 independently rehashed files. Its first packaging attempt failed on
container-owned files; the partial archive is retained, and only that
validation directory's ownership was corrected before repacking.
The [tested image was deployed](data/toolbox-deployment-v2-20261211.json)
to `fbv3-toolbox:local`; the prior image remains available as
`fbv3-toolbox:ctxfuzz-20261211-pre-extraction`. A fresh
[installed Qwen round trip](data/toolbox-qwen-roundtrip-v2-20261211.json)
also passed at 128K context. The earlier 47-test container regression remains
at `5b022dd`; the later archive change has its own exact-revision acceptance.
A [non-root recipient check](data/installed-recipient-nonroot-20261211.json)
then reproduced the same fault using the existing host UID/GID and Docker
group. All 8,195 output files belonged to the host user and were readable
without an ownership repair, matching the normal launcher's user model.
The [installed submission-export check](data/installed-submission-gate-20261211.json)
also rejected `export --require-reportable` for the actual known-issue run,
left its report byte-identical, and published no partial archive. Its initial
use of an unpacked report was correctly rejected because `export` requires a
saved run; that control is retained.
The [current native doctor](data/native-doctor-acceptance-v2-20261211.json)
also passed all 11 checks on the same final code fingerprint, including a new
sanitizer/libFuzzer compile/run and the existing Qwen4 tool-call round trip.
A [three-pair extraction comparison](data/report-extraction-performance-20261211.json)
then used the same real 8,075-entry inih archive and Windows-mounted output
filesystem. Avoiding repeated parent-directory creation reduced median
extraction time from 144.91 to 84.85 seconds (41.4%). Every retained file was
independently checked against the archive manifest after timing. The initial
unfinished second trial is retained; later checks used eight hashing workers
and kept their extracted outputs. Both implementations still performed the
same archive-layout, link, and destination-filesystem validation.
The [saved-writer browser check](data/context-live-browser-20261211.json) also
rendered the actual completed continuation in Chromium at desktop and phone
widths, including the measured mutation counts and reused analyses.
The later [active-campaign browser check](data/context-active-browser-20261211.json)
opened the actual running writer's live page and verified its current agent,
seven reused analyses, mutation counters, and phone-width layout.
The [Windows PowerShell 5.1 check](data/windows-powershell-acceptance-20261211.json)
accepted the launcher syntax. Actual execution from the WSL UNC checkout was
blocked by the machine's unsigned-script policy; that policy was left intact,
so this does not count as a Windows launcher execution pass.
The [container cleanup acceptance](data/volume-cleanup-acceptance-20261211.json)
on `5b022dd` checked the real Docker daemon: session cleanup removed its own
anonymous volume, left the other session running, and preserved the named
volume. Run cleanup then removed the remaining owned anonymous volume. The
real compiler/libFuzzer smoke check also passed. This uses Docker's
[anonymous-volume cleanup semantics](https://docs.docker.com/reference/cli/docker/container/rm/)
without pruning unrelated containers, images, or volumes.

## Native scheduling cost

The same pinned jsmn source and reviewed harness were compiled with Clang 18
and ASan/libFuzzer. Each version executed 500,000 inputs with five fixed random
seeds; ordinary/context-enabled arms rotated order on one CPU. An identical-code
control measured timing noise. A separate control removed scheduling-code
coverage instrumentation before comparing the bounded seed cache.

| Implementation | Context-enabled median executions/s | Ordinary median executions/s |
| --- | ---: | ---: |
| Uncached, scheduling coverage disabled | 260,958 | 153,015 |
| Cached, scheduling coverage disabled | 329,913 | 155,375 |

The cache improved the context-enabled median by about 26% in this workload.
Each matched random seed saved 0.40–0.45 seconds per 500,000 executions. This is
a scheduling-cost measurement, not evidence of better bug discovery. The
[full timing data](data/native-scheduling-performance-20261211.json) preserve
all controls, compiler identity, source/binary hashes, and individual runs.

A subsequent [seed-integrity cost control](data/native-seed-integrity-performance-20261211.json)
measured the first-load SHA-256 validation added to that cache. The unchanged
jsmn target again ran 500,000 inputs for each of five fixed seeds. The context
arm measured 299,708 executions/s before and 309,005 after; the identical-code
control itself varied from 329,415 to 299,603 executions/s. These measurements
do not establish a speed improvement, but retain the observed cost and timing
noise of validating each cached seed's content identity.

For a fresh deployment, use the pinned commands in
[local-model acceptance](local-models.md#check-real-discovery-and-delivery).
Enable the feature with `--set directed.context_guidance=true` and retain
misses as well as successful findings.
