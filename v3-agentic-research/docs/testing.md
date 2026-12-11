# Testing FBv3

The [business contract audit](test-contracts.md) maps every test module to the
customer behavior it protects and identifies the independent acceptance checks.

Run the unit suite from `v3-agentic-research/`:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q
```

CI also downloads the immutable OASIS SARIF 2.1.0 errata schema and verifies
its SHA-256 before validating exported reports. To run that independent
consumer locally, download it with `python tests/sarif_contract.py /tmp/sarif-schema.json`
and set `FBV3_TEST_SARIF_SCHEMA=/tmp/sarif-schema.json` for the test command.
The validator also checks the standard's text-column convention, which the
JSON schema alone cannot express. Reviewed historical input archives remain
unchanged; newly generated reports must satisfy the current standard.

The default suite excludes tests that start real Docker containers, real
model sessions, or a separately installed browser. The portable launcher tests execute Bash and PowerShell
when those shells are installed. Set `FBV3_TEST_BASH` or
`FBV3_TEST_POWERSHELL` to require a particular executable; a missing explicitly
selected shell fails the test instead of silently skipping it.

The browser acceptance opens the actual local live page in Chromium, observes
a phase change without a web server, checks desktop and phone layouts, and
follows its final report link. Run it with:

```bash
python -m pip install playwright==1.65.3
python -m playwright install --with-deps --only-shell chromium
python -m pytest -q -m browser
```

Set `FBV3_TEST_BROWSER_OUTPUT` to retain desktop and phone screenshots.

Test the exact Linux toolbox interpreter and hash-locked dependencies with:

```bash
docker build --target test -t fbv3-toolbox:test .
docker run --rm --network none --memory=4g --memory-swap=4g --cpus=2 \
  --pids-limit=1024 fbv3-toolbox:test
```

The real Docker integration suite compiles and executes unchanged upstream
zlib. Its fixture pins both the compiler image and the source commit. It also
checks compiler diagnostics, rejected overlays, read-only source mounts,
unusual path characters, generated inputs, runtime bundles, and cancellation
of a live replay or source-build container while preserving its build log.
A debugger regression probes the real zlib entry through
the analysis-image fallback when its pinned builder lacks gdb. The suite also builds and runs zlib with the `small`
profile and checks that compiler parallelism respects its one-CPU limit:

```bash
docker build -f docker/test-zlib.Dockerfile -t fbv3-test-zlib .
docker pull alpine@sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1
FBV3_TEST_IMAGE=fbv3-test-zlib python -m pytest -q -m docker
```

The Docker suite also runs the installed CLI as a customer: scan a real
prebuilt zlib target without an agent, independently measure its selected entry
with LLVM, move the saved run, remove access to the original build paths,
continue the hunt, and deliver an archive to an offline recipient. A separate
standard-library reader recomputes every archive digest. Transit corruption
must be rejected, and unpublished session data must stay out of the export.
It also checks real UBSan, MSan, and AFL builds through scan and continuation.
The required-build acceptance gives the harness stage a recorded provider
response with a coverage-only compiler-option error. The real zlib compiler
must reject it, its diagnostic must reach the next repair round, and the
corrected recipe must produce address, coverage, and undefined builds.
An independent LLVM replay then proves that the accepted coverage binary
executes the unchanged upstream `compress2` function.
Each engine must load the target's saved `.dict` file, including after a
continuation. A separate real AFL test publishes a seed after initialization
with an old modification time and observes the engine opening the numbered
peer input through Linux inotify. It then independently hashes the AFL queue
and requires every final input in the saved corpus.
The same pinned zlib image also checks that AFL++ executes the native context
mutation stage, including builds without Python support:

```bash
FBV3_TEST_IMAGE=fbv3-test-zlib python -m pytest -q -m docker tests/test_afl_business.py::test_real_afl_executes_context_mutation_stage
```

For a real known-defect runtime check, set `FBV3_TEST_CONTEXT_CASE` to a JSON
file outside the checkout and run `python -m pytest -q -m docker
tests/test_real_context_acceptance.py`. The case names a previously reviewed
`run`, `source_commit`, and `logic_group`, a clean `seed_hex`, the arguments to
`submit_context` and `submit_mutator`, expected `crash_classes`, and a
`fault_frame` such as `["parse", "parser.c", 42]`. This test reuses the exact
saved source and binaries, executes the actual mutation worker and independent
crash monitor, and retains `acceptance.json` under `runs/context-tests/`.
It measures targeted execution, not discovery. A separate blind-discovery
case can set `"context_guidance": true` in its existing external case file.

The pinned Alpine image provides an incompatible runtime: Docker's own loader
failure must become an incomplete scan with its log retained in the archive.
Controlled provider executables replay fixed refusal events through a real CLI
scan and Docker workspace. Both providers must stop immediately without fallback,
and the resulting report must remain exportable.
Another journey cancels or forcibly interrupts a live scan, recovers it through
the public CLI, checks that an unrelated container survives, and continues from
the saved source and corpus. It covers the metadata layout of older interrupted
runs as well as current runs.
Image identity is also tested independently: a private tag initially points to
the real zlib builder, then moves to an incompatible image. The saved scan must
continue with the original immutable image and record that identity, including
when its first run found no crashes.

Every toolbox build independently compares the installed wheel's Python files
with the selected source and exercises its console entry point from an unrelated
directory. The toolbox test stage removes the source package before running the
ordinary suite, so missing wheel contents cannot be hidden by checkout imports.
The toolbox CI also invokes the installed CLI with its output on an actual
32 MiB Docker tmpfs. The scan must reject that filesystem before checking
provider logins or preparing images, preserve existing customer files, and
leave no partially initialized run directory. The check then fills only that
dedicated tmpfs, verifies that a real `ENOSPC` cannot truncate existing metadata,
frees the test space, and publishes a complete replacement. It also consumes
space after the run-storage monitor starts, then checks that its released
reserve permits a complete result file. The real zlib suite separately checks
all 97 standalone coverage executions inside a 256 KiB profile filesystem.

The first integration run builds the workspace image if necessary. Later runs
reuse it. The tests cap each container and remove only containers carrying
their own run labels. To use an existing compatible OSS-Fuzz zlib image, set
`FBV3_TEST_IMAGE` and, if its harness has a different location,
`FBV3_TEST_OVERLAY` when running `tests/test_docker_integration.py`. The complete
business acceptance suite requires the pinned fixture built above.
An explicitly selected image must be available; otherwise the integration
suite fails instead of reporting an entirely skipped successful run.
When a real Docker test fails or its saved run contains a crash, its complete
temporary directory is retained as a compressed archive with a SHA-256 sidecar
under `runs/acceptance-evidence/`. Set `FBV3_TEST_ACCEPTANCE_EVIDENCE` to choose
another durable directory. These private archives include the original builds,
inputs, logs, and reports; they must not be committed or published as CI artifacts.

For a complete source-to-report check, use a real checkout and the portable
instructions in [portable.md](portable.md). Keep a finite whole-run budget:

```bash
./fbv3.sh doctor --no-agent --smoke
./fbv3.sh scan https://github.com/zserge/jsmn.git \
  --revision 25647e692c7906b96ffd2b05ca54c097948e879c --budget 20 \
  --duration 480 --sessions 1 -o runs/jsmn-check
./fbv3.sh view runs/jsmn-check --report
./fbv3.sh findings runs/jsmn-check --json
./fbv3.sh export runs/jsmn-check -o jsmn-check-reports.tar.gz
./fbv3.sh verify-bundle jsmn-check-reports.tar.gz
```

A run with no crashes is a valid result. If it finds a crash, inspect its exact
submission blockers with `findings`, finish pending verification with `triage`,
then run `verify-report` and `reproduce` on the exported package. The upstream
feedback and fix-verification workflows are documented in
[upstream-policy.md](upstream-policy.md).

An opt-in pytest regression exercises the same workflow with a pinned upstream
jsmn checkout, automatic entry selection, both real compiler builds, an
independent harness review, measured directed coverage, and an integrity-checked
report export. It requires a working Docker installation and either a logged-in
subscription CLI or a running local model. It is excluded from both the ordinary and Docker suites:

```bash
FBV3_TEST_AGENT_BACKEND=codex python -m pytest -q -m agent
# For an account with approved Daybreak access, explicitly add:
FBV3_TEST_AGENT_BACKEND=codex FBV3_TEST_AGENT_DAYBREAK=1 \
  python -m pytest -q -m agent
# With your existing model service configured as described in docs/local-models.md:
FBV3_TEST_AGENT_BACKEND=local FBV3_LOCAL_URL=http://127.0.0.1:8080/v1 \
  python -m pytest -q -m agent tests/test_agent_integration.py
```

Use `claude` instead of `codex` to exercise that provider. Set
`FBV3_TEST_AGENT_LOCAL_SETTINGS` to a JSON object with `context_tokens`,
`max_output_tokens`, `reasoning_effort`, `sampling`, `family`,
`reasoning_format`, and/or `chat_template_kwargs` to test a local model
with the exact inference configuration being evaluated. These settings are
passed through the public CLI and retained in the real run. Keep the context
size within the running server's allocation. Use `FBV3_LOCAL_MODEL` to select
the ID advertised by the server. For example, once a self-hosted Kimi server is
available locally:

```bash
FBV3_TEST_AGENT_BACKEND=local \
FBV3_LOCAL_URL=http://127.0.0.1:8001/v1 \
FBV3_LOCAL_MODEL=moonshotai/Kimi-K2.6 \
FBV3_TEST_AGENT_LOCAL_SETTINGS='{"family":"kimi","context_tokens":131072,"max_output_tokens":8192,"reasoning_effort":"high"}' \
FBV3_TEST_AGENT_OUTPUT=runs/kimi-acceptance \
  python -m pytest -q -m agent tests/test_agent_integration.py::test_real_source_to_verified_report
```

The same test accepts a MiniMax server and its loaded model ID. Protocol tests
in `test_local_families.py` exercise wire compatibility; only runs against the
actual selected model count as model acceptance. Set
`FBV3_TEST_AGENT_SANITIZERS=address,undefined` to require both real sanitizer
builds in addition to coverage. Set
`FBV3_TEST_AGENT_PROJECT=inih`, `FBV3_TEST_AGENT_PROJECT=tinyexpr`, `FBV3_TEST_AGENT_PROJECT=libyaml`,
`FBV3_TEST_AGENT_PROJECT=pugixml`, or `FBV3_TEST_AGENT_PROJECT=yyjson` to exercise the pinned INI parser, C expression
parser, YAML stream parser, C++ XML/XPath library, or JSON reader; the default is `jsmn`. Their accepted entry points come
from the upstream public APIs. With yyjson selected, the separate
`test_real_yyjson_entry_analysis_uses_the_documented_public_api` test runs a
five-minute analysis and checks every ranked symbol against the pinned
header's documented API declarations, before its implementation section.
Set `FBV3_TEST_AGENT_FUNCTION` to one of the fixture's documented entries
to require a particular API, for example `yyjson_incr_read`. This invokes the
public `--function` option and checks that the delivered selection retains
that exact entry. Keep these targeted runs separate from automatic entry-ranking
evaluations; both still require independent harness review, completed directed
analysis, measured coverage, and a verified export.
Set `FBV3_TEST_AGENT_PREPARE_POLICY=1` to also
derive a policy from the real source. The test independently checks every
proposed source quotation and document hash, and requires explicit review
before any proposal becomes active. Backend fallback is
disabled so the test verifies that the selected backend can handle every role. Each invocation gets
a unique directory under `runs/agent-tests/`; set `FBV3_TEST_AGENT_OUTPUT` to
choose a different evidence directory. The test retains the complete run and
command log even when an assertion fails. It has a 20-minute scan budget and
does not retry a provider security refusal. Set `FBV3_TEST_AGENT_BUDGET` to a
different positive number of minutes when the machine needs more build time.
Set `FBV3_TEST_AGENT_DURATION` to control the fuzzing allowance per target.
A zero-crash run can pass. The test starts the public CLI in a separate process,
checks the frozen commit with Git, and verifies the delivered archive using an
independent reader rather than relying only on FBv3's own summary and verifier.

To check a mature hunt after an upgrade, create a private JSON case containing
absolute `parent` and `output` directories, `group`, `binary`, an independently
checked `source_commit` and `binary_sha256`, and `backend` (`claude`, `codex`, or
`local`). A local continuation retains its parent's inference settings;
optional `local_url` and `local_model` fields select the running server.
Optional `daybreak: true` requests already-approved Codex access. An optional
`cli` argument array can select the real portable launcher and its workspace;
otherwise the test uses the installed native CLI. `duration_seconds` can select
a shorter positive target duration (the default and maximum are 900 seconds).
The source, coverage, new-analysis, and delivery requirements stay the same. Run:

```bash
FBV3_TEST_CONTINUATION_CASE=/private/continuation-case.json \
  python -m pytest -q -m agent tests/test_real_continuation.py
```

This gives the continuation a 20-minute budget, verifies the source with Git
and hashes the actual binary, requires fresh measured coverage and new finder
work, and rejects repeated seed/mapper setup. The original run remains intact.
All new reports, inputs, and command logs stay in the selected output directory.

For a retained real finding, the recipient acceptance test can replay both the
original harness and the independent production program, then require three
clean executions after an upstream fix. Create a case JSON outside Git with
`archive`, `archive_sha256`, `finding`, `source_commit`, `crash_class`,
`fault_function`, `upstream_url`, `patch`, and `patch_sha256`. Check those
expectations against the upstream issue and exact patch before running it;
do not derive the expected answer from FBv3's report. Paths are relative to the
case file. If the independently replayed production application receives a
different ASan stack-boundary label, record its exact observed label as
`production_crash_class`; the harness retains `crash_class`. The selected case
must describe a technically confirmed issue that is already known upstream,
so the test also checks that it is held from being reported as new.

```bash
FBV3_TEST_REPORT_CASE=/path/to/reviewed-case.json \
  python -m pytest -q -m docker tests/test_real_report_acceptance.py
```

For real minimization acceptance, also provide `minimization_input` and
`minimization_input_sha256`. Independently replay that larger input against the
unchanged saved target before recording its hash. Run
`tests/test_real_report_minimization.py` with the same environment variables.
It requires a smaller input, three sanitizer replays at the original fault
location, and unchanged original report evidence.

This test needs the exact saved Docker images and no agent login. It retains
new reproduction evidence under `runs/report-tests/`; set
`FBV3_TEST_REPORT_OUTPUT` to choose another directory. An explicitly selected
missing or invalid case fails. With no case selected, this optional private
evidence test is skipped. Never commit the case, report, crash input, or patch
from an actual finding.

The independent security-impact reviewer has a separate real-model
acceptance journey. Create a private case with `source_run`, `finding`,
`source_commit`, `crash_class`, `fault_function`, `upstream_url`, and `backend`.
Select a previously retained real defect whose security impact and existing
upstream report you have independently checked. The test copies the saved run,
repeats production triage, requires a separately recorded security review,
checks that the upstream duplicate stays held, and verifies the delivered
evidence. Optional `required_impacts` and `forbidden_impacts` lists pin the
security consequences established by the external evidence; for example, a
known availability flaw must not become an unsupported code-execution claim.
Use `backend: local` with optional `local_url`, `local_model`, and
`local_settings` fields to keep model inference on this computer and repeat the
evaluated context, output, reasoning, and sampling configuration. It does not
publish an issue or alter the original run.

```bash
FBV3_TEST_SECURITY_CASE=/private/security-case.json \
  python -m pytest -q -m agent tests/test_real_security_acceptance.py
```

Set `FBV3_TEST_SECURITY_OUTPUT` to choose where to preserve the new evidence.

To measure discovery of a known defect, create a separate external case with
`repository`, `source_commit`, `backend`, `crash_classes`, `fault_function`,
`fault_file`, `fault_line`, `upstream_url`, and nonempty `oracle_files` entries
containing `path` and `sha256`. Check those expectations against unchanged
upstream code, a real reproduction, and the upstream fix first. Optional
`required_impacts`, `forbidden_impacts`, `budget_minutes`, `duration_seconds`,
`local_url`, `local_model`, and `local_settings` pin the evaluation conditions.
The test gives the model only the repository and revision, then requires
measured analysis and coverage, a technically confirmed matching defect, an
independent security review, the correct upstream disposition, and a verified
report archive. A missed defect or unfinished triage fails while retaining
the complete run:

```bash
FBV3_TEST_DISCOVERY_CASE=/private/discovery-case.json \
  python -m pytest -q -m agent tests/test_real_discovery_acceptance.py
```

Set `FBV3_TEST_DISCOVERY_OUTPUT` to choose the evidence directory. The known
defect's trigger and patch are never passed to the scan.

A separately reviewed, reproducible detector event can also be a negative
security case. Independently replay its original binary and check the actual
production behavior before recording the expectation. The private JSON contains
`source_run`, `finding`, `source_commit`, `crash_class`, `fault_function`,
`input_sha256`, `group`, `binary`, `binary_sha256`, `backend`,
`expected_statuses`, `forbidden_impacts`, and `oracle_files` (each with `path`
and `sha256`). Paths are relative to the case file. Local model connection and
inference settings use the same optional fields as the positive case above.
Optional `budget_minutes` selects a whole-operation budget (default 20).
The test copies the saved run, verifies the independent evidence and original
bytes, requires the real detector event to remain reproducible, rejects false
security-impact claims, and independently checks the delivered archive:

```bash
FBV3_TEST_NEGATIVE_SECURITY_CASE=/private/negative-case.json \
  python -m pytest -q -m agent tests/test_real_negative_acceptance.py
```

Set `FBV3_TEST_NEGATIVE_SECURITY_OUTPUT` to retain the new run and command log.
Retrying a moved run uses its saved source, runtime binary, harness and build
recipe. The original hunt's external seed directories, coverage build and
integration draft are not prerequisites for replaying retained findings.
This acceptance does not replace the independently adjudicated discovery and
triage corpus required by `fbv3 quality`.

The optional `tests/test_real_feedback_acceptance.py` reads a real public
upstream issue into a copy of a completed scan. Extend the private case with
`feedback_source_run`, `feedback_finding`, and `feedback_statement` containing
the independently checked `url`, `author`, `association`, and `body_sha256`.
Choose a statement by a public reporter who is not a verified maintainer.
The test checks the fetched identity and text, keeps the old report and crash
input, blocks submission while feedback is unanswered, rejects an attempted
maintainer rule, and exports the preserved history. It only reads upstream;
it never posts an issue or comment. A changed upstream statement invalidates
the recorded expectation and needs independent review before updating the case.

For verified maintainer discussion sync, set `FBV3_TEST_MAINTAINER_CASE` to a
separate private JSON containing `run`, `source_commit`, `finding`, and
`statements`. Each statement records an independently checked `url`, `author`,
`association`, and `body_sha256`. The same test module imports the real comments,
syncs twice, checks that the second sync adds nothing, and exports each retained
statement with the original report history. This case also remains outside Git.

The optional `tests/test_real_image_transfer.py` accepts
`FBV3_TEST_IMAGE_REPORT=/path/to/completed-clean-run`. It exports the run's
recorded images, independently reads the compressed Docker archive, compares
the actual image configuration and filesystem layers, loads it, and rejects a
corrupted delivery. Set `FBV3_TEST_IMAGE_OUTPUT` to place retained bundles on a
disk with enough space. `FBV3_TEST_IMAGE_BUNDLE` may point to a bundle already
exported from that run when another full copy would waste disk space.

The repository's GitHub Actions workflow installs and independently verifies
the wheel on Windows, macOS, and Linux, runs launcher checks on those hosts,
explicitly exercises Windows PowerShell 5.1 and the macOS
system Bash, runs the native unit suite and actual toolbox test image, and
checks cancellation of real subprocess trees on all three platforms. Windows
uses a kill-on-close Job Object, so timed-out Git transport children cannot
keep the operation's output pipes open. The workflow also executes the real
Docker integration suite on Linux. A locally successful
Linux run does not establish that the hosted Windows/macOS jobs have passed;
check their results for the commit being released.

Keep real scan outputs, crash inputs, reports, image bundles, login data, and
exported findings in ignored work directories. Commit implementation changes,
documentation, and ordinary regression fixtures separately.
