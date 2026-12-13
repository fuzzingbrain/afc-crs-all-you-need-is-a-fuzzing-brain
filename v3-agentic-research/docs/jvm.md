# Java/JVM with Jazzer

Use an existing local model server or a logged-in Codex/Claude CLI. Install the
Jazzer toolchain in the same Docker engine that runs FBv3:

```sh
./fbv3.sh setup --language jvm
./fbv3.sh doctor --language jvm --smoke --backend local
./fbv3.sh scan https://github.com/OWASP/json-sanitizer.git \
  --language jvm --backend local --allow-build-network \
  --budget 20 --duration 600 --set directed.context_guidance=true \
  -o runs/json-sanitizer
./fbv3.sh summary runs/json-sanitizer
./fbv3.sh export runs/json-sanitizer -o runs/json-sanitizer.tar.gz
./fbv3.sh verify-bundle runs/json-sanitizer.tar.gz
```

Windows uses `.\fbv3.ps1`. A native installation uses `fbv3`.
Replace the source and backend as needed; `--revision COMMIT` pins a repository.
Build network access permits real Maven/Gradle dependencies. Fuzzing and crash
reproduction run without network access. Select Java explicitly with
`--language jvm` (or `java`).

FBv3 retains source analysis, public API selection, build/repair, independent
harness review, measured JaCoCo coverage, seed exploration, function analysis,
hypothesis verification, PoC attempts, crash replay, production reproduction,
security review, upstream checks, reports, and continuation.
The [final retained Netty continuation](data/jvm-final-continuation-20261212.json)
reused six assessments, completed a seventh, and independently verified one
hypothesis. Its PoC timed out after starting with only 24 seconds left; the
[retained timeout and scheduling regression](data/jvm-hypothesis-budget-20261212.json)
leave verifier/PoC work queued unless at least 40 seconds remain. The
follow-up [status check on the same input and runtime](data/netty-observation-status-20261213.json)
showed that the returned request carried a decoding failure even though the
channel stayed active. The original observation therefore does not demonstrate
successful decoding. A later [Netty continuation](data/netty-continuation-review-20261213.json)
observed the decoding failure and no inbound message for a subsequent valid
request on the same decoder. Its verifier rejected the inherited hypothesis.
The run finished with zero reportable bugs and two condition-worker timeouts.
`jvm_observe` may omit both input arguments for a self-contained Java program;
FBv3 supplies and records an empty file. The
[real rejected-observer replay](data/jvm-self-contained-observation-20261212.json)
executes the identical program against the unchanged Netty runtime and retains
its actual HTTP output, compiled classes and empty-input hash.

Large model-generated recipes can submit `build_sh_file` and
`harness_code_file` paths to UTF-8 workspace files, with the corresponding
inline fields empty. The submission freezes their exact contents and records
their hashes. When the metadata is large too, write the complete arguments as
a JSON workspace file and call `submit_jvm_build_file(recipe_file="/ws/...")`.
It accepts up to 4 MiB, applies the same field and citation contracts, and
records the recipe file hash alongside any source-file hashes. The local
integrator accepts either submission form, including during its final turns.
The [real Netty control](data/jvm-build-file-submission-20261212.json)
checks byte-identical recipes and retains the three original output-limit
failures that motivated this path.

Runtime context guidance adds source-cited conditions and bounded Python mutations whose outputs
are independently executed. A bounded worker keeps measuring new corpus inputs
and applying accepted mutations throughout the hunt. JaCoCo supplies method, line,
and branch counts. The worker skips a script's own no-progress outputs and
already-taken edge goals, pauses unproven scripts after six measured trial inputs,
and gives previously productive scripts 16 measured trials without progress.
An older script stays active until its replacement executes successfully. The
[real scheduling replay](data/jvm-mutation-scheduling-20261212.json) and
[retained-trial comparison](data/jvm-pending-mutators-20261212.json) record these
limits and their observed effects.
`directed.libfuzzer_max_len` sets an explicit mutation limit. Its default `0`
includes the largest initial seed and increases the limit when later corpus
inputs require it. Controlled restarts retain each execution log and Jazzer
deduplication token; `fuzzer-segments.json` records the actual limits and exits.
The [real large-input control](data/jvm-input-limits-20261212.json) verifies the
complete late-arriving seed against unchanged JsonSanitizer bytecode.
An engine-identified timeout or memory-limit input is retained and excluded from
a separate, synchronized execution corpus. Restarts remain bounded by the same
deadline and `jvm.max_crashes`; a repeated fatal input stops that retry path.
Unfinished runs also preserve inputs generated in this separate corpus. The
[real Lucene control](data/jvm-resource-restarts-20261212.json) records four
actual engine executions and 612 retained corpus inputs.
Corpus measurement keeps a bounded directory cursor across worker slices and
alternates newer and older inputs. Temporary measurement failures retry up to
three times without blocking other inputs. The
[retained Netty corpus control](data/jvm-corpus-sampling-20261212.json) compares
the previous 16,384-input limit with traversal of all 21,606 distinct recorded
inputs, then executes one previously omitted input in the unchanged JVM runtime.
The validated toolchain also exposes exact outgoing bytecode
edges: query `read_seed_cov(target="project/file.java:42")`, then copy an untaken
ID into `branch_goal={"kind":"jvm_bytecode","edge_id":"..."}`. The recursive
condition queue records the measured parent-to-child transition. Each new edge
also includes a bounded original instruction window with operands and available
local-variable names, helping distinguish comparisons on the same line. Source-level
true/false polarity and call order remain unproven.
`trace_jvm_calls(seed_sha256, methods)` observes normal returns of selected
compiled methods on a measured input. It retains bounded actual arguments,
return values, receiver types and caller stacks. Verified observations are
reused by default; `refresh=true` repeats execution. Bind a returned event to
the same input with `submit_context(jvm_call={"trace_id":"...","sequence":1})`. The
[Java 8/11/17/21/25 control](data/jvm-call-observations-20261212.json) compares real API
output and project coverage with ordinary Java, and checks portable restoration
and changed-evidence rejection. Observers share one hash-checked compiled call
graph per runtime. Missing calls and exceptional paths remain unproven.
Use `phase="entry"` to observe mutable arguments before the method changes them.
Entry and return traces are separate executions; they do not prove invocation pairing.
Exact `<init>(...)V` descriptors are supported too. A constructor return observation
records the initialized receiver type; a constructor entry does not prove completion.
The [Lucene constructor control](data/jvm-constructors-20261212.json) checks exact
overloads, constructor references, ordinary Java output and unchanged coverage.
The [Netty defect/fix control](data/jvm-netty-call-observation-20261212.json)
observes the unexpected second request's actual URI only in the vulnerable version;
ordinary Java output and project coverage remain unchanged by observation.
The [mutable-argument control](data/jvm-call-entry-20261212.json) checks ordinary
Java output, identical project coverage, five JDKs and saved-report restoration.
`inspect_jvm_class(class_name)` resolves superclass, interfaces, constructors and method descriptors in
the pinned target JDK, including named modules. Its retained witness identifies
the loaded class resource. Use it to resolve reflective argument types. The
[signature and PoC control](data/jvm-class-signatures-20261212.json) covers five
JDKs, named modules, and the previous blind run's actual argument-type failure.
The [class-hierarchy control](data/jvm-class-hierarchy-20261212.json) explains
why the blind SnakeYAML run's mapping-shaped canary did not instantiate a List,
then verifies the correctly typed input against the unchanged runtime.
`jvm_observe(java_source, input_path)` compiles an ordinary Java helper against
the retained target dependencies and runs it with the pinned target JDK. Declare
`package fbv3.observe; public class Observation` with a `main(String[] args)`;
the first argument is the read-only input file. Print genuine API results for
inspection. The helper source, compiled classes, input, logs and runtime identity
are retained and checked before export. This does not establish fuzz-harness
reachability or a confirmed finding. The
[Netty observation control](data/jvm-api-observation-20261212.json) checks an
ordinary request, an actual compiler rejection, and different public output
from unchanged defective and fixed upstream releases.
Rejected and interrupted build diagnostics also retain checked observations
under `results/jvm-build-attempts/ROUND/execution/api-observations`. The bounded
export includes an entire observation or records its omission; it does not
publish a partial witness as usable evidence.
`jvm_probe` also returns the security hooks loaded by that exact Jazzer execution,
bound to the runtime and log hashes. Analysis and PoC sessions receive the initial
receipt. A loaded detector or engine honeypot is a lead; ordinary production
reproduction must still establish the security consequence.
The [detector control](data/jvm-detectors-20261212.json) distinguishes a real
SnakeYAML SSRF signal from an unrelated reflective argument error.
New source analysis records each entry's documented constructor or factory.
Public constructors can themselves be entries: use `package.Class.<init>(...)V`.
Analysis and harness inspection preserve the selected overload, including Java
constructor references and the enclosing-instance parameter of member classes.
`entry-setup.json` resolves the actual harness receiver against compiled classes;
a known replacement with a restricted configuration is rejected. Independent
review also checks unresolved receivers, setters and input flow before approval.
Source analysis also names required downstream methods in `jvm_processing_chain`.
`processing-chain.json` binds each one to initial coverage or an intact input probe;
an unexecuted required handler prevents harness acceptance. Review checks the
whole requested composition, including its output contracts. The reviewer receives
the initial step status; a rejected or interrupted review still retains completed
probe evidence in the processing-chain receipt.
An inferred descriptor can be corrected only by a unique compiled method in the
cited source file. Explicit target descriptors and ambiguous overloads stay fixed;
`processing-chain-resolution.json` records every correction or unresolved match.
The [Netty processing-chain control](data/jvm-processing-chain-20261212.json)
rejects the actual incomplete blind-run pipeline and accepts the measured full pipeline.
The [model-generated Netty control](data/jvm-netty-compatibility-20261212.json)
also verifies all ten selected steps using the original Qwen harness and input probes.
The [real receiver control](data/jvm-entry-setup-20261212.json) accepts SnakeYAML's
default loader and rejects the previously generated `SafeConstructor` substitution.
Exact target descriptors prioritize the requested overload. Bounded compiled
paths retain synthetic accessors and other unmeasured intermediate methods;
they remain static candidates. The [real compiled-path control](data/jvm-compiled-paths-20261212.json)
covers Java 8, Okio, coroutines and Closure Compiler's 14,375 measured methods.
Analysis visits the selected API and its measured required processing steps before
configuration helpers. With context guidance enabled, those processing steps also
seed the compiled call-path ordering. `results/jvm-analysis-queue.json` records
the execution proof, source-selected order, coverage, and compiled-path priority.
After the selected API, required processing methods with more uncovered branches
receive earlier analysis. The counts come from the exact hashed initial JaCoCo
XML; if any required method lacks matching evidence, the original processing
order is retained. The source-selected chain position remains visible in every
priority record.
The [real Netty queue replay](data/jvm-processing-complexity-20261212.json)
retains all 16,165 methods and advances the measured HTTP decoder from fifth
to second, using its 21 uncovered branches. This ordering result does not claim
that the new analysis has found a defect.
The [Netty scheduling control](data/jvm-processing-priority-20261212.json)
checks all 16,165 methods and brings the actual decoder and aggregator into the
first seven analyses and the first 100 coverage-frontier locations.
Finders receive the matching compiled source-line range and nearby measured
processing requirements. The complete source-selected chain is available in
`/ws/state/jvm-processing-chain.json`; this ordering is not presented as a
dynamic trace. The [finder-context control](data/jvm-finder-context-20261212.json)
checks the actual Netty decoder's 368–567 range and its neighboring components.
The earlier [Qwen processing-chain run](data/qwen-netty-processing-20261212.json)
covered all ten selected methods but still missed the known framing defect;
its stable documented exception was correctly retained as a harness issue.
Later function analyses receive related saved hypotheses and their verification
status. The full `/ws/state/jvm-hypotheses.json` snapshot retains failed PoCs;
distinct root causes and new measured consequences remain independently reportable.
The [priority control](data/jvm-analysis-priority-20261212.json) reorders the real
SnakeYAML and Closure Compiler queues without removing measured methods.
The [real branch-guidance control](data/jvm-bytecode-guidance-20261212.json)
checks direct and recursive mutation, portable restore, and exported replay.
The [instruction-context control](data/jvm-bytecode-context-20261212.json)
checks ordinary Java, Jackson, and json-sanitizer against the earlier edge receipts.
The [Qwen branch baseline](data/qwen-jvm-bytecode-baseline-20261212.json)
reached 512/541 branches and rediscovered a stable bounds exception. Its nine
targeted mutation trials did not flip the chosen edge; triage remains pending.
The [instruction-context repeat](data/qwen-jvm-bytecode-context-20261212.json)
reached 516/541 branches and completed all nine model sessions. Two mutations
flipped their parent input's selected edge, which the wider corpus had already
covered; this does not establish a coverage advantage over the baseline.
Model-facing coverage replies are bounded; complete per-input measurements remain
in the cited `coverage.json` and witness files, with compressed raw branch receipts.
The full edge inventory is stored once per runtime; the reply gives its path.
Per-input ledger rows retain covered lines and exact edges; the complete source
inventory remains in the saved JaCoCo XML and `coverage.json`.
The [Jackson measurement](data/jvm-probe-efficiency-20261212.json) records the
combined analyzer's equivalent evidence, timings, and retained sizes.
The [sparse-ledger control](data/jvm-sparse-coverage-20261212.json) retains the
same 1,854 covered features in 163 KB instead of 2.11 MB per input.
The [Netty evidence-decoding control](data/jvm-evidence-decoding-20261212.json)
reduces redundant counter conversion and branch-inventory construction. Five
unchanged witness reads retain the same complete result hash; their local
profile time falls from 3.04 to 2.85 seconds.
The [verified XML-cache control](data/jvm-coverage-cache-20261212.json) reads
one original Netty witness five times in 1.26 seconds instead of 3.12 seconds,
with identical complete results. Five different inputs took 3.09 seconds versus
2.85 seconds. The cache holds one serialized measurement of at most 16 MiB;
every lookup rechecks the XML hash, class selection, and raw bytecode evidence.
Ordinary multi-release JAR coverage reports reuse a private compiled copy of
the same report helper. The cache binds the immutable runtime image, helper
source, JaCoCo JAR and every compiled class; changed cached bytes force a
rebuild. Mutable images and unavailable compilers use the original source
launcher. Each report retains its helper receipt alongside the coverage files.
The [real Netty control](data/jvm-coverage-tool-20261212.json) preserves identical
XML and all 2,228 selected class files. Median reporting time fell from 2.95 to
2.29 seconds; the installed cache compiled once and completed its cached report
in 2.33 seconds.
After measuring reachability, `jvm_probe(..., measure_coverage=false)` runs a
fresh candidate and retains its execution log and fault without starting another
coverage analyzer. The [Netty probe control](data/jvm-fast-probe-20261212.json)
observes the same real exception in 9.50 seconds versus 13.58 seconds with full
coverage. Ordinary probes still measure coverage by default. Exact-input coverage
queries and context mutations can reuse an independently checked prior measurement
from the same unchanged runtime. The
[Commons Compress control](data/jvm-measurement-reuse-20261212.json) executes the
original saved script, checks its actual output hash, and avoids another Jazzer
execution while preserving the previous bytecode-edge observation.
When a saved input predates its engine's precise-branch validation,
`read_seed_cov` reports `branch_upgrade_available`. A fresh `jvm_probe` can add
the new edge evidence only when ordinary coverage and execution observations
still match. It retains the original witness and its hash. The
[Netty upgrade control](data/jvm-branch-upgrade-20261212.json) adds 1,308 checked
edge features to an actual retained request without changing its original evidence.
JVM mutation measurements receive the actual time left after running the script.
The [Netty mutation-budget control](data/jvm-mutation-budget-20261212.json)
records five coverage-report failures from a completed run; three had incorrectly
paused a script that had already produced four coverage gains. Coverage failures
now retain their output hash and probe witness, are counted separately from
script failures, and do not trigger the three-broken-script limit or consume the
measured-trial window. Sixteen consecutive measurement failures still pause the
script so a broken coverage service cannot consume the entire run.
If the exact failed output later gains an intact saved measurement, the scheduler
can rerun its original script once, require the identical output hash, and reuse
that independently checked measurement. The original failed trial and its hash
remain in the recovery record. A changed output or damaged witness cannot become
a successful measurement, and recovered coverage receives no new-feature credit.
The [real Netty recovery control](data/jvm-measurement-recovery-20261212.json)
executes the saved script in its pinned container, restores the actual failed
measurement from later coverage of identical bytes, and validates the resulting
ledger while retaining the original run unchanged.
The host decoder can reuse a previously verified static branch inventory when
the complete raw receipt differs only in valid per-edge coverage bits. The
source bytes, matched methods and decoder identity must still match, and each
input retains its own raw-receipt hash, execution hash and covered-edge set.
The cache retains at most four serialized inventories within 16 MiB.
The [real Netty ledger control](data/jvm-static-receipt-cache-20261212.json)
checks all 27 saved inputs and every evidence table unchanged. Two full rebuilds
fell from 43.90/44.47 seconds to 21.37/20.75 seconds, with a 2.07 MB cache.
Sparse per-input XML decoding validates every line counter while allocating
records only for covered lines. The [same real ledger](data/jvm-sparse-xml-decoding-20261212.json)
retains identical decoded coverage, method mappings and all eight evidence
tables; it reduces constructed line records from 1,814,454 to 124,392, with
full rebuilds falling a further 5.3% from 21.11/21.49 to 19.99/20.36 seconds.

The default image is `fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-unsafe1-legacy1-utf8`, with a UTF-8 locale, JDK 21 and
JaCoCo 0.8.16. It builds a pinned Jazzer 0.30.0 source patch that fixes cumulative
coverage IDs, retains the initial empty-input coverage, and preserves Unsafe
and replacement security checks in legacy dependency bytecode. The first setup needs
about 4 GiB of build memory; existing saved runs keep their original image IDs.
The [legacy-hook control](data/jvm-legacy-hooks-20261212.json) covers real classfile
48/50/52 detectors, all upstream Unsafe bounds cases, and Netty's defect/fix pair.
The [seven-JDK acceptance](data/jvm-legacy-jdk-acceptance-20261212.json) repeats
the complete defect/fix, production replay, UTF-8 and JNI checks on the corrected engine.
The [UTF-8 acceptance](data/jvm-utf8-toolchains-20261212.json) repeats the five-JDK
defect/fix matrix plus real Ant, Closure and LZ4 JNI builds.
The [Lucene control](data/jvm-coverage-integrity-20261212.json) compares the
same real corpus with ordinary Java and JaCoCo; all four coverage counters agree.
The [current-engine edge control](data/jvm-current-engine-edges-20261212.json)
also checks the shipped legacy-hook engines on JDK 25 and 27 against ordinary
JaCoCo, including all 54,142 Lucene bytecode edges. It also validates the preceding
Unsafe-corrected engine still used by a retained Netty run. Their exact tool hashes now
enable precise branch guidance. An ordinary request through the retained Netty
runtime independently yields 1,311 covered edges from a 30,694-edge inventory.
Repeated checks of the same retained measurement reuse a bounded compact
branch summary after rehashing its raw execution, branch receipt, decoder,
metadata, and associated source files. The full inventory is decoded when it
must be published. The [Netty cache control](data/jvm-branch-cache-20261212.json)
reduces repeated-read median time from 1.21 to 0.107 seconds while retaining
changed-evidence rejection. Seed verification hashes the canonical inventory
without expanding its JSON; the same control reduces that separate check from
0.203 to 0.015 seconds. Repeated checks of one target edge retain only that
record, with a 64 KiB limit, and rehash the inventory on every lookup. The same
control measures 0.207 seconds for a full lookup versus 0.016 seconds for the
checked cached record.
Use `--set jvm.image=IMAGE` for an existing compatible image. A retained run pins
its image ID, source, recipe, classpath, and complete runtime hashes.
Install another target JDK with `setup --language jvm --jdk 8`, `11`, `17`, or
`25`; select the image printed by setup. For example:

```sh
./fbv3.sh setup --language jvm --jdk 8
./fbv3.sh scan ./legacy-java-project --language jvm --backend local \
  --set jvm.image=fbv3-jazzer:0.30.0-fbv3-coverage2-faults1-unsafe1-legacy1-utf8-jdk8 \
  --budget 20 -o runs/legacy-java-project
```

The target uses the selected JDK. Source and bytecode analysis use a compatible
modern JDK; multi-release JAR calls use the target runtime's class version.
Custom older images can set `FBV3_JAVA_TOOLS_HOME` to a JDK 17 or newer.
The [JDK acceptance matrix](data/jvm-jdk-matrix-20261212.json) records unchanged
json-sanitizer defect/fix controls on all five runtimes.
Multi-release JAR coverage selects the classes used by the target JDK, honors
explicit JAR-version properties, and retains selected class hashes. The
[Jackson control](data/jvm-multirelease-20261212.json) covers a real Maven-built
shaded JAR, single-input measurements, and verified export.
The [Commons Text review](data/qwen-commons-text-review-recovered-20261212.json)
records a complete local-Qwen security review, known-CVE disposition, offline
production replay, and measured decode speed.
Public Maven advisories are bound to the source repository and exact package
version, including projects hosted outside GitHub. Bitbucket and GitLab.com fix
references retain immutable commit IDs and available patches. GitLab.com issue
and merge-request searches retain discussion hashes and compare fixed base/head
commits. Unsupported or incomplete searches remain pending upstream work.
The [public-forge control](data/jvm-public-forges-20261212.json) records actual
SnakeYAML advisory and F-Droid issue/MR results.
Historical advisories without a source-repository URL can also bind through
the affected package's hash-checked POM and its declared HTTPS project subtree.
This does not establish a duplicate automatically; the triager still compares
root causes. The [Commons Compress control](data/jvm-historical-advisories-20261212.json)
retains the actual API response and restores four omitted 2021 advisories,
including [CVE-2021-35517](https://github.com/advisories/GHSA-xqfj-vm6h-2x34).
For original Jazzer script/command-injection findings, `verify_reproducer` can
retain a fresh, hash-checked `code_execution_file` witness. The
[Commons Text control](data/jvm-code-execution-20261212.json) verifies actual
JDK 8 script execution twice and the fixed release twice; source review is
still required.
For a project that needs a different compiler, select an existing build image:

```sh
./fbv3.sh inspect-jvm ./my-java-project
./fbv3.sh scan ./my-java-project --language jvm --backend local \
  --allow-build-network --set jvm.build_image=my-java-builder:17 \
  --budget 20 -o runs/my-java-project
```

The inventory identifies Maven, Gradle, Ant and Bazel projects, modules, JDK
requirements, and existing main/Jazzer/JUnit/Spring entries. The build image
and Jazzer runtime are pinned separately. Large framework builds may need
`--profile standard` and explicit build/fuzzer memory limits.
Default production reproducers also work in JDK-only images; a custom Python
input generator requires Python 3 in that image.
For Ant or Bazel projects, install the optional JDK 21 builder:

```sh
./fbv3.sh setup --language jvm --build-tools
./fbv3.sh scan ./my-java-project --language jvm --backend local \
  --allow-build-network --set jvm.build_image=fbv3-java-builder:jdk21-v6 \
  --budget 20 -o runs/my-java-project
```

It supplies Ant and checksum-pinned Bazelisk; the project's own wrapper or
`.bazelversion` selects its build version.
Combine `--build-tools` or `--native-libraries` with `--jdk VERSION` when those
tools must run on another target JDK.
Packaged target versions are 8, 11, 17, 21, 25, 26 and 27.
`setup --language jvm --jdk 27` selects the coverage3 engine with the pinned
Java 27 runtime. Building that engine requires the standard resource profile
and a 4 GiB container limit. Saved runs retain their recorded engine.
The [Java 26 control](data/jvm-jdk26-20261212.json) checks actual classfile
version 70, vulnerable/fixed coverage, ordinary Java replay and exported evidence.
The [Java 27 control](data/jvm-java27-20261212.json) repeats those checks for
classfile version 71 and real LZ4 JNI defects. Its coverage engine also matches
ordinary JaCoCo on all 54,142 measured Lucene bytecode edges.
The [real build-system acceptance](data/jvm-build-systems-20261212.json)
records Apache Ant 1.10.15 and Bazel-built Closure Compiler 20240317, including
measured source coverage and verified report exports. Complete recipes are in
the [integration tests](../tests/test_jvm_build_system_integration.py).
The [Okio control](data/jvm-kotlin-20261212.json) covers Java APIs implemented
in Kotlin, exact source selection, Kotlin fault frames, report recovery, and
verified export. Its call observations match ordinary Java output and preserve
project coverage. Saved recipes without `source_languages` retain Java-only mapping.
The same control verifies that `resume` preserves different compiler and target JDKs.
The [kotlinx.coroutines control](data/jvm-source-packages-20261212.json) verifies
declared-package mapping for flat Kotlin source layouts and preserves old recipe behavior.
The [Kotlin inline-source control](data/jvm-kotlin-smap-20261212.json) maps compiled
calls and exact branch edges through Kotlin's SMAP. It keeps original bytecode
coordinates, stable edge IDs, and readable older evidence; unknown locations stay explicit.
The [packaged-image regression](data/jvm-packaged-toolchains-20261212.json)
repeats Ant, Closure and LZ4 against the current coverage-correct images.
For JNI projects, `setup --language jvm --native-libraries` installs
`fbv3-jazzer-native:0.30.0-fbv3-coverage2-faults1-unsafe1-legacy1-clang18-v6`. Select it with `--set jvm.image=IMAGE`.
It includes Clang 18 ASan/UBSan, native build tools, and JDK 17 for older
generators through `$JAVA17_HOME`; the default runtime remains JDK 21.
Production review can retain exact, hash-checked third-party JARs with
`verify_reproducer(runtime_dependencies=[...])`. The project is rebuilt from
its unchanged sources; reproduction stays offline.
Fatal JNI inputs remain in the crash evidence. If they interrupt JaCoCo replay,
FBv3 measures the remaining corpus and records the exact excluded inputs.
The [LZ4 Java control](data/jvm-jni-20261212.json) reproduces CVE-2025-12183
twice in ordinary Java and verifies that the fixed API avoids the same native
overread. Its separate Java exception remains recorded for review.

A saved recipe can be supplied with `--set jvm.initial_build=/path/build.json`.
It retains the complete workflow and its review/coverage requirements.
Failed builds retain bounded dependency-class inventories. The integrator can
use `inspect_jvm_build_class` to resolve exact methods from that build's real
JARs. [Petclinic and JDK controls](data/jvm-build-symbols-20261212.json) verify
the retained compiler evidence and portable inspection results.
The [local Qwen recovery](data/qwen-petclinic-build-recovery-20261212.json)
builds the genuine Spring/H2 application and finds a pagination error that also
reproduces through HTTP; its independent security-impact review remains pending.
With context guidance enabled, `query_call_graph` reads exact compiled method
descriptors, source lines, lambda handles and virtual-dispatch candidates.
The graph is bound to the retained runtime; dynamic reachability still requires
an execution witness. `queue_condition` retains recursive caller/callee work
across continuation. Its worker remeasures accepted mutations against the
original context; Java line transitions remain explicitly unproven conditions.
Condition sessions require at least 40 seconds of their assigned window before
taking a queue lease, and recheck that minimum after waiting for a model slot.
Short remaining windows leave the task pending for continuation.
The [real Netty scheduling replay](data/jvm-condition-budget-20261212.json)
preserves the queue from a 31-second mutation session that timed out during
coverage measurement; the updated scheduler leaves that same task unclaimed.
The same run also completed one short mutation task and timed out a second
16-second analysis task. The floor can defer useful short work; those tasks
remain queued, and this control does not claim a measured net discovery gain.
An assigned session's explicit-input `read_seed_cov` also records the original
exact bytecode edge. Once that edge changes from untaken to taken, undispatched
tasks for the same root are retired while accepted and active work remain.
The [retained json-sanitizer control](data/condition-root-satisfaction-20261212.json)
checks the actual tool, source and execution receipts, then publishes and restores
the resulting queue. A JaCoCo source-line hit does not retire condition work.

| Recipe fields | Use |
| --- | --- |
| `harness_sources` | Additional Java helper files |
| `class_path_dirs`, `source_roots` | Pin dependency JARs and select module sources |
| `source_languages`, `source_excludes` | Map Java/Kotlin implementations; exclude exact source-relative platform files or directories |
| `source_encoding`, `harness_encoding` | Explicit upstream and harness character sets; both default to UTF-8. Compile with the matching `javac -encoding` option. |
| `source_mapping` | `package-v2` matches declared Java/Kotlin packages and Java Unicode identifiers; saved `package-v1` and missing-field `path-v1` mappings stay unchanged |
| `build_dependencies`, `build_dependency_dirs` | Retain third-party compiler/generator JARs for offline rebuilds |
| `target_method`, `original_harness_path` | Reuse an unchanged upstream JUnit `@FuzzTest` |
| `jvm_args`, `target_args`, `runtime_env` | JVM properties, module options and initialization arguments |
| `runtime_files`, `workdir_files`, `runtime_setup_sh` | Retain real resources and initialize local application dependencies |
| `native_sanitizers` | Request `address` or `undefined` instrumentation for compatible JNI builds |
| `semantic_properties` | Source-cited public output contracts checked against real API results |

The [legacy-source control](data/jvm-source-encoding-20261212.json) compiles
unchanged Commons Lang 2.6 with ISO-8859-1, measures its actual implementation,
and checks the documented exception, restoration and export.

For a documented output invariant, declare a property such as
`{id:"html_script_embedding",description:"...",citations:["project/file.java:50-70"],check:{kind:"forbidden_bytes",value_base64:"PC9zY3JpcHQ=",ascii_case_insensitive:true}}`.
Compile the harness with `$FBV3_PROPERTY_CLASSPATH` and call
`fbv3.api.PropertyChecks.check("html_script_embedding", actualResult)`.
FBv3 pins the generated checker and contract, then independently reviews the
source citation and input-to-output path. Each new `semantic_properties`
declaration registers its ID when the normal build regenerates the checker.
An ID missing from the current rule table is a missing declaration, rather
than evidence that its predicate kind is unsupported. Reviewers request a
declaration and rebuild when the actual checking API can express a documented
genuine-output contract. They can cite the exact
`/ws/harness/fbv3-property-api/PropertyChecks.java:line`; FBv3 checks it against
the pinned compiled checker, or a retained implementation receipt when no
properties have yet been registered. Production reproduction writes the
ordinary API result to a file and uses a `property_output` oracle; the verifier
checks its hash and the original predicate. New recipes also support
`{kind:"integer_range",minimum:0,maximum:1024}` for an inclusive range and
`{kind:"allowed_integers",values:[100,413,417]}` for a bounded set. Call the
same `PropertyChecks.check(id, actualLong)` overload on the genuine public API
result or accessor. The independent review must connect the bound or set to
the cited public contract and actual configuration. A computed pass/fail value
is not the API result. Production reproduction encodes the actual signed long
as exactly eight big-endian bytes, for example with `DataOutputStream.writeLong`;
the oracle independently applies the original numeric predicate. Saved older
byte-only checker implementations retain their original identities and behavior.
The [numeric-output acceptance](data/jvm-integer-properties-20261212.json)
compares signed boundary values in real Java 8, verifies overload errors, and
checks genuine lengths and 100/413/417 responses from unchanged Netty.
The
[json-sanitizer control](data/jvm-semantic-properties-20261212.json)
reproduces CVE-2021-23899 in unchanged 1.2.1, checks 1.2.2, then verifies
continuation and an exported ordinary-Java replay.
The [Netty HTTP control](data/jvm-netty-framing-20261212.json) checks a rejected
request body's framing against unchanged 4.2.21 and fixed 4.2.22, then rebuilds
both offline and verifies the exported ordinary-Java reproducer.
The [local Qwen review](data/qwen-jvm-semantic-properties-20261212.json)
passed all four independent review roles, matched the known advisory, and
replayed the exported production bundle. Its measured decode rate was 132.44 tokens/s.
The [blind Qwen scan](data/qwen-jvm-semantic-blind-20261212.json) independently
selected the contracts and found the same known CVE's CDATA variant. The initial
20-minute scan ran out of review time; separate review confirmed the defect,
matched its advisory, and replayed the exported ordinary-Java reproducer.

`{runtime}` expands to the retained runtime directory. Each initialized execution
gets a fresh temporary working directory. Missing build tools, services, credentials
or dependencies are recorded as requirements/build failures; FBv3 does not replace
them with stub implementations. See the [real project adapter tests](../tests/test_jvm_project_integration.py)
for complete recipes.
The [project adapter acceptance](data/jvm-project-adapters-20261212.json)
records unchanged Picocli/Gradle, JPMS named-module continuation, Spring
Petclinic/H2, upstream JUnit, and cross-JDK runs, including coverage,
pinned dependencies and verified exports.
The [Spring entry control](data/jvm-spring-entry-20261212.json) also verifies the
real `BeanFactory.getBean(Class)` receiver against ordinary Java and measured
controller coverage.

The [blind Picocli/Qwen evaluation](data/jvm-picocli-model-evaluation-20261212.json)
retains two analysis failures and two real scans. The completed Gradle scan
covered 790/1864 methods and 1457/5055 branches. The repeat accepted its first
build and found a stable argument-file exception; ordinary-Java reproduction
passed after the JDK-only reproducer fix. Independent security review marked
it `out_of_scope`. Both scans retain zero reportable vulnerabilities.

Java catch clauses and cited public declarations are independently inventoried
with javac. Filters need a public/protected `throws` clause, `@throws` Javadoc,
an explicit Javadoc throw statement linked to the exception type, a documented
public exception type, or non-test API documentation. Imports,
private implementation details and historical tests are insufficient.
After the real build, javac resolves both sides against the compiled classpath;
same-named exceptions from different packages cannot authorize each other.
The [public-contract control](data/jvm-exception-contracts-20261212.json) checks
eight real library versions and repeats the Commons Text defect/fix replay.
The [compiled-type control](data/jvm-resolved-exceptions-20261212.json) also checks
package-name collisions and named Java module continuation.
The [Netty compatibility control](data/jvm-netty-compatibility-20261212.json)
recovers a real prose-only public exception contract and rejects negated claims.
Catch-and-rethrow adapters are accepted when javac proves every normal path
propagates the caught failure or its actual cause. The
[reflection and Spring control](data/jvm-exception-flow-20261212.json) preserves
a real Lucene failure and builds Petclinic against its actual Spring/H2 dependencies.
Crash replay prioritizes saved Jazzer security signals and reserves time for
reviewing stable findings. Unfinished inputs stay pending and can be processed
with `fbv3 collect-crashes RUN --budget 20`.
PoC retries require a new, intact probe from the current session. Ordinary
exceptions need the verifier's exact `poc_signature`; unrelated cast or argument
errors remain crash evidence and do not complete the hypothesis.
The [replay control](data/jvm-replay-budget-20261212.json) retains both the
interrupted batch and its successful continuation.
The [Lucene blind scan](data/qwen-lucene-constructor-v4-20261212.json) retained
three stable crash groups at the review deadline. Its independently discovered
array-bounds input reduces to `#{2}` and reproduces in ordinary Java across
[six released versions](data/jvm-lucene-arraybounds-20261212.json). A
[separate Qwen review](data/qwen-lucene-arraybounds-review-20261212.json)
verified the exported production replay and classified the observed library
exception as `out_of_scope` under Lucene's security contract.
New JVM fault signatures skip Jazzer's `jaz.Zer`/`jaz.Ter` detector frames to
identify the actual project call site. Saved runtimes retain their signature
version for replay and continuation.
Version 4 identifies `StackOverflowError` by a dominant, repeatedly observed
project call cycle. Every callsite remains part of the identity; missing or
different cycles do not match. The [real Lucene control](data/jvm-recursion-identities-20261212.json)
checks the original rotated replays, fresh Jazzer executions, ordinary Java,
a full source build and a verified 109-file report export.
The packaged engine records actual `Throwable` classes and source frames separately
from overridable messages. On older engines, hidden types remain
`jvm.unknown-throwable`, with the original log and located frames.
Reports never infer an exception class from the first word of its message.
The [throwable control](data/jvm-throwable-format-20261212.json) checks the hidden
type independently with ordinary Java and replays all three signature versions.
The [packaged-engine control](data/jvm-runtime-throwables-20261212.json) verifies
exact runtime types, unchanged Lucene coverage, and JDK 8–27 regression results.
The [signature control](data/jvm-fault-signatures-20261212.json) verifies both
versions and independently replays the newly exported SnakeYAML report.
`fbv3 resume RUN --budget 20 -o runs/continued` reuses that runtime and corpus;
`--restart` rebuilds and reviews it. Interrupted builds retain their failed attempts.
Continuations and rebuilds also receive finished, independently replayed
`harness_issue` audits for the same unchanged source. Their exact failure inputs,
checked source/harness citations, and audit hashes are retained under
`shared/state/prior-harness-feedback.json`. A rebuild repairs a known defective
saved recipe before compiling it. Cited prior harness files live under
`shared/state/prior-harnesses/RUNTIME_SHA256`, so their old line numbers cannot
silently refer to the replacement harness. The replacement still receives ordinary
independent review. The [Netty feedback control](data/jvm-harness-feedback-20261212.json)
preserves the real incomplete-request close input and its P1 exception-contract
audit. Later rebuilds recheck up to eight same-source ancestors, so a repaired or
interrupted intermediate run does not discard those regression inputs. Each
retained issue identifies the original audited run. Completed independent build
rejections are also recovered under `shared/state/prior-rejected-reviews.json`,
with the original reviewed harness, checked source citations, runtime identity,
and intact failed reviewer probes. Reviews may also cite exact
`/ws/harness/file:line` locations; those bytes must match the frozen recipe,
and an upstream source citation is still required. Recovery redirects such
citations to the retained original harness. Their conclusions must be rechecked against
the current harness and supported property API before repair or approval. The
[rejected-review control](data/jvm-rejected-reviews-20261212.json) retains the
actual Netty stackless close failure and the intermediate review that missed it.
The next frozen rebuild completed in three build rounds. Its independent
reviewer replayed both retained ordinary-close regression inputs with exit 0,
verified every required processing step, and accepted a source-backed CONNECT
response check on real encoder bytes. The source and failed inputs were
unchanged. Numeric limits and arbitrary status-set predicates remain outside
that frozen runtime's property API; the current [integer property API](data/jvm-integer-properties-20261212.json)
can represent bounded signed-long ranges and sets. The [latest intact accepted
review](data/jvm-accepted-reviews-20261212.json) is now also recovered under
`shared/state/prior-accepted-reviews.json`.
Its previous checker implementation is verified against the runtime, and the
feedback names any newly supported check kinds. A fresh rebuild reconsiders
previously unrepresentable source-backed contracts before compiling the old
recipe unchanged. A reused older runtime keeps its actual pinned capabilities,
and every replacement still needs independent review. This build-only result
makes no discovery claim.
The subsequent [numeric-check rebuild](data/jvm-numeric-review-20261212.json)
completed, but its reviewer incorrectly treated undeclared property IDs as
unsupported predicate kinds. That run is retained as failed semantic acceptance.
The corrected review context explains normal checker regeneration and permits
citations to the checked generated API, including its pinned compiled identity.
The [corrected model-generated rebuild](data/jvm-numeric-build-20261212.json)
then completed in one build round. Independent review accepted the CONNECT
response check, the configured 0–1024 aggregated-content bound, and the documented
100/413/417 aggregator response set. Six real probes and ordinary Java output
observations support the review, including both retained close-path regressions.
The [first blind continuation](data/jvm-numeric-hunt-20261212.json) completed
four method assessments and ten context-mutation trials, gained one measured
branch, and retained zero findings. Its seven model sessions all completed;
the result does not establish discovery of the separately known framing defect.
The [branch-priority continuation](data/jvm-branch-priority-hunt-20261212.json)
then reused those four assessments and completed fresh analyses of
`HttpObjectDecoder.decode` and `MessageAggregator.decode`. Its 28 context-mutation
attempts included one useful attempt, while final measured coverage remained at
2,062 branches and no finding was retained. Two short condition sessions timed
out; their actual receipts informed the later scheduling-budget correction.
Reviewers start with `jvm-review.json`, also available as `jvm-review-index.json`.
Its hashed field files retain the complete recipe, source analysis, prior
reviews and independently measured coverage. Each context and full coverage
inventory has a content-addressed path, so a later review of the same runtime
does not overwrite an earlier review's referenced evidence.
The review context includes exact coverage for requested methods and links to
the hashed full method/line inventory, so large projects do not fill the initial
model response with millions of unrelated coverage entries.
The [first retained Netty control](data/jvm-review-context-20261212.json) preserves all
16,165 measured methods and every line entry while reducing the 16.8 MB review
document to 156 KB of detail and a 3,977-byte starting index.
The [field-publication control](data/jvm-review-fields-20261212.json) addresses
the next real reviewer reading both documents at once: the default document
is now a 10,049-byte index, every original field reconstructs exactly from
its hashed file, and a later review preserves the earlier references.
An intact independent harness approval may also be reused when the saved runtime,
FBv3 implementation, source analysis, requested entries, processing-chain requirements,
reviewer configuration and known rejected-review/harness evidence all match. The
current run must independently prove its required processing chain. The original
completed session and its source/runtime/review hashes remain the authority;
`results/jvm-review-reuse.json` names that origin explicitly. Any missing or changed
receipt triggers a fresh review. The exact original reviewer context, completed
session result, tool identity and policy receipt are retained under
`results/jvm/review-origin/`, with their hashes in the reuse record and report
export. Ancestor recovery checks up to `jvm.review_history_limit` finished runs
(default 32, supported range 1–128), re-reading each original audit or review;
cycles and changed source stop recovery. Set `jvm.reuse_completed_review=false` to require
a new independent reviewer even for an identical continuation.
The [long Netty history control](data/jvm-long-history-20261212.json) follows
the actual continuation chain: the old eight-run bound loses its original
audited close-path regression, while the 32-run default recovers the intact
input, replay and source-cited audit. A fresh independent review still passes.
The [real same-version Netty continuation](data/jvm-review-reuse-20261212.json)
retains the exact independently approved review bytes and newly proves all
processing steps. It completes in 0.67 minutes with no new model session,
compared with 3.73 minutes and a 186-second reviewer in its fresh-review parent.
The [portable-receipt acceptance](data/jvm-review-portability-20261212.json)
repeats that workflow with original-session transport enabled: 3.37 minutes for
the independent parent, 0.65 minutes and zero new sessions for its continuation.
The resulting archive verifies all 111 files, including the four byte-identical
original reviewer receipts.
`--restart` retains parent provenance and reusable source analysis while
starting fresh JVM method assessment and context-mutation state.
The [three real power-recovery continuations](data/jvm-power-resume-20261212.json)
used the same unchanged Netty source and accepted runtime. The last completed
all nine saved inputs in 18 minutes 30 seconds, after the earlier run left two
replays pending. All three retained zero reportable vulnerabilities. The last
production replay also confirmed that a normal pipeline handles the documented
channel-close event and exits cleanly. JVM crash-path P1 review now explicitly
checks documented ordinary exceptions escaping missing or overly narrow harness
catches, including cleanup paths.
The subsequent [real Netty rebuild](data/jvm-netty-harness-rebuild-20261212.json)
replayed the previous failure during independent harness review, accepted the
documented close-exception fix, and completed without that crash group. It
retains one unclassified stackless exception and zero reportable vulnerabilities.
The reviewer also identified discarded output observations; subsequent reviews
must check whether genuine output can express a documented security-relevant
contract before accepting an empty semantic-property list.
Completed seed exploration is also reusable when its source session, report, and
every submitted input remain intact in the resumed corpus. The retained
`results/jvm-seeding.json` receipt records the original session and input hashes.
Set `directed.reuse_completed_analysis=false` to repeat that work. The
[power-interrupted Netty control](data/jvm-seed-reuse-20261212.json) checks all
20 original inputs and rejects reuse when even one is missing.
Stable positive JVM replays can also continue when the accepted source, runtime,
replay count, and configured execution settings are identical. FBv3 checks each original
input and independently decodes the hashed replay logs again, then queues the
finding for current production, security, and upstream review. Negative and
resource-limit observations are executed again. Set
`triage.reuse_completed_replays=false` to force fresh replay. The
[retained Netty control](data/jvm-replay-continuation-20261212.json) restores
three real inputs and one crash group without repeating nine JVM executions.
Portable reports include bounded build logs, recipes, harness sources, and review
receipts under `results/jvm-build-attempts`. Rejected builds also retain initial
coverage and probe inputs/logs/XML, prioritized within the 64 MiB diagnostic limit;
omitted large files are listed. These diagnostics do not include a runnable binary.
The [rejected Netty control](data/jvm-rejected-measurements-20261212.json)
rechecks the full processing chain after verified export and offline unpacking.
After a stopped or killed scan, `fbv3 recover RUN` preserves measured JVM coverage,
raw inputs, and context evidence. It can also repair an interrupted report export
without running the model again.
Saved engine timeouts and memory-limit inputs remain resource observations.
Coverage replay excludes only an engine-identified exact input from its measured
copy. The [Lucene control](data/jvm-engine-resource-20261212.json) verifies this
using a timeout discovered by ordinary fuzzing.
Use `fbv3 collect-crashes RUN --budget 20` to finish saved-input replay without
a model login; `--workers N` bounds concurrent replay containers.

Unexpected exceptions, security-sanitizer findings, and explicit properties can
produce candidates. A Java exception alone is never a reportable vulnerability.
Within the same review state, bound output-property failures and high/critical
Jazzer security signals come first, followed by JVM heap/stack exhaustion and
then ordinary unchecked exceptions. The
[real queue replay](data/jvm-triage-priority-20261212.json) records this ordering;
the production, security and upstream checks still decide reportability.
The [retained Commons Compress queue](data/jvm-resource-priority-20261212.json)
moves its two stable heap-exhaustion groups from positions 10 and 14 to 1 and 2,
with the same 16 findings and unchanged review evidence.
For a Jazzer path-traversal finding, `production_oracle` can verify an actual
file created outside the application's permitted output directory. Its content
hash, original input, fault identity and fresh execution are checked; independent
source and security-impact review still decide whether the finding is reportable.
For an original loopback SSRF finding, `production_oracle={kind:'http_request',
port:18080,method:'GET',path:'/exact/path'}` records a real HTTP request from the
ordinary application. The listener stays inside the offline container; the
saved receipt includes the method, path and request-body hash. This oracle
requires Python 3 in the reproduction image.
The [Commons Text control](data/jvm-ssrf-20261212.json) observes CVE-2022-42889
twice through ordinary Java in 1.9 and observes no request with 1.10.0 defaults.
The [SnakeYAML control](data/jvm-snakeyaml-20261212.json) observes real JDK service
discovery through 1.33's default loader, checks 2.0 twice, and replays the export.
The [blind Qwen run](data/qwen-snakeyaml-blind-20261212.json) independently found
the known deserialization mechanism and a real Jazzer reflection signal. Its
production RCE proof was insufficient; the report remains `harness_only`.
The [128k follow-ups](data/qwen-snakeyaml-followups-20261212.json) retain the failed
reflective-constructor PoC, restricted-loader substitution and detector-capability
misjudgment. None produced a confirmed finding. They motivated independent
entry-configuration checks and measured detector receipts.
The [ZT Zip acceptance](data/jvm-zip-slip-20261212.json) reproduces the public
CVE-2018-1002201 with a supplied ZIP: ordinary Java writes outside the extraction
directory in 1.12 and rejects it in 1.13. Qwen completed all four review roles,
identified the original advisory and exact fix, and correctly retained it as a
known issue. The exported production reproducer also passed offline.
The same production-reproduction, security-impact, and upstream gates used for
native findings apply. See [measured acceptance](data/jvm-acceptance-20261211.json)
for the unchanged json-sanitizer vulnerability/fix, continuation, context mutation,
and exported-report replay control. It uses a supplied regression input and is
not a claim of blind model discovery.

A separate [ordinary-seed baseline](data/jvm-ordinary-discovery-20261211.json)
found the same known defect without a supplied trigger: 31/34 methods and
478/541 branches. Its independently discovered input reproduced 3/3 times
through a standalone Java program before the fix and exited cleanly 3/3 times
after it. This establishes fuzzer discoverability; it does not establish a
model advantage. Saved crash, timeout, and memory-limit inputs remain available
for review, including when a whole-run deadline interrupts replay.
Completed replays that report a Java exception without a source-located signature
use `unclassified_fault`; their original logs and observed exception classes stay
available without creating a crash group. The
[Netty stackless-exception control](data/jvm-stackless-replay-20261212.json)
reclassifies three previously negative inputs from their intact saved logs,
without executing them again or inventing source frames.
When finding review finishes early, its remaining wall-clock budget returns to
deferred JVM inputs. A newly registered crash group yields to ordinary triage;
previously reviewed groups are not reviewed a second time in that run. The
[retained Netty reserve control](data/jvm-replay-reserve-20261212.json) finishes
two deferred inputs with four fresh JVM executions in 21.37 seconds, leaving no
pending replay and retaining the same single crash group.

The first [blind Qwen scan of v1.2.3](data/jvm-model-filter-miss-20261211.json)
missed that defect because its harness swallowed the exception. This retained
failure motivated the exception-contract gate above.

The [repeat blind scan](data/jvm-model-discovery-20261211.json) found that
defect: 30/48 methods, 476/685 branches, and one stable crash group. Its
standalone production reproducer and exported report replay passed. Independent
security review classified it as `out_of_scope`; a catchable Java exception did
not establish service-level impact. The original run also retains its late
finder timeout. Continuation now preserves submitted hypotheses and records a
normal exploration deadline as `budget_exhausted`.
The [real continuation](data/jvm-continuation-20261211.json) completed with the
same runtime and retained corpus. See the [installed deployment checks](data/jvm-deployment-v5-20261212.json)
for package tests, Jazzer execution, and the existing Qwen service connection.

The [Commons Compress resource regression](data/jvm-commons-compress-20261212.json)
uses unchanged 1.20 and 1.21 sources. A supplied 2 KiB TAR reproduces the known
CVE-2021-35517 heap exhaustion in ordinary Java 3/3 times; the fixed version
rejects it cleanly 3/3 times. This checks a real resource defect, not blind discovery.

A separate [blind Qwen scan](data/jvm-commons-compress-blind-20261212.json)
found the same memory-exhaustion location without a supplied trigger. It measured
90/2591 methods and 270/6647 branches, with 15 stable crash groups. The discovered
input reproduced in ordinary Java 3/3 times using the harness's public lenient
parser mode; 1.21 rejected it cleanly 3/3 times. The scan exhausted its budget
during triage, so it retains zero reportable findings and can be continued.
The [20-minute continuation](data/jvm-commons-compress-continuation-20261212.json)
completed all seven model sessions and 39 input replays. It reached 274/6647
branches; its five context-mutation trials added no new coverage.
The [finder recovery control](data/jvm-finder-recovery-20261212.json) replays
the original turn-limited finder and a later completed session. A missing final
assessment now preserves submitted hypotheses and allows the next method to run
when time remains. Three consecutive incomplete finder sessions stop the queue;
an accepted assessment resets that limit. Cancellation, provider refusal, and
other nonrecoverable session failures still stop immediately. The report keeps
the missing method incomplete instead of claiming it was analysed.
JVM assessments distinguish remaining assigned-method work from optional wider
follow-ups. A complete submission requires an empty `remaining`; an incomplete
one must explain the work still needed. The
[real Netty submission replay](data/jvm-assessment-submission-20261212.json)
preserves all 15 accepted assessments, gives precise feedback for seven
completion conflicts, and continues to reject seven invalid source citations.
Recovery also checks finder outputs that reached disk before an interrupted
orchestrator could update its analysis checkpoint. The
[actual power-interrupted Netty control](data/jvm-assessment-recovery-20261212.json)
restores one completed assessment after checking its run, runtime, method, and
citations against the unchanged source. Repeating recovery does not count it
twice, and the interrupted scan remains visibly incomplete.
Finder hypotheses that reached the tool's submission log before the database
checkpoint are recovered as unverified work. Their session/local identities and
database rows commit together, so a repeated recovery keeps the existing
verification state. A truncated final JSONL record does not discard earlier
complete submissions. The [Commons Compress recovery control](data/jvm-hypothesis-recovery-20261212.json)
checks this boundary using the original accepted hypothesis and a private copy
of its run database.
