# Portable FBv3

The Docker toolbox runs FBv3, its subscription CLIs, and a private Linux Docker
Engine in one persistent service. Windows, macOS, and Linux use the same build,
fuzzing, triage, and report code. You only install Docker and clone this
repository on the host. Agent work uses a Claude/ChatGPT subscription or an
[existing local model service](local-models.md); a prebuilt baseline scan can
run without either. The toolbox installs FBv3 and its build tools, while you
manage the inference service and model weights separately.
Use `doctor --no-agent` when preparing a machine only for baseline fuzzing or
replaying saved reports.
Add `--smoke` to compile and execute a small AddressSanitizer/libFuzzer target
in the selected toolchain. This checks that the compiler, Linux execution, and
workspace mounts actually work, without starting an agent. The check runs
without network access and removes its temporary files and container.
For Java, use `setup --language jvm`, then
`doctor --language jvm --smoke`. This installs and checks Jazzer in the toolbox's
own engine. See the [Java workflow](jvm.md).

Use Docker Desktop in Linux-container mode on Windows or macOS. Docker Engine
with the Compose v2 plugin also works on Linux. Assign at least 2 GiB to Docker
for lightweight targets, or 8 GiB or more for larger projects, and keep enough
disk for the target's toolchain and builds. See [Small computers](#small-computers)
for the automatic resource profile. The toolbox runs as
`linux/amd64` so existing OSS-Fuzz images also work on Apple Silicon; emulation
can make builds and fuzzing slower.
The launchers check the engine's container mode before building. `doctor`
shows the engine architecture, storage driver, effective memory/CPU allocation,
and workspace disk space so setup problems are visible before a hunt starts.

## First run on macOS or Linux

Fetch only FBv3 when starting from a fresh machine. These Git commands also
work in Windows PowerShell:

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain.git fbv3
git -C fbv3 sparse-checkout set v3-agentic-research
cd fbv3/v3-agentic-research
```

From `v3-agentic-research/`:

```bash
./fbv3.sh setup
./fbv3.sh login codex       # or: ./fbv3.sh login claude
./fbv3.sh doctor --smoke
./fbv3.sh scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --budget 20 --duration 600 -o runs/first-scan
./fbv3.sh open runs/first-scan
./fbv3.sh findings runs/first-scan
```

`./fbv3.sh --help` (or `.\fbv3.ps1 --help`) shows the launcher's top-level
usage without contacting Docker. `version --json` shows the installed code
fingerprint and key dependency versions. Every new run saves the same
information in `results/tool.json`; reproduction attempts retain it too.
The terminal summary shows the recorded FBv3 code fingerprint, so an older
toolbox run can be distinguished from the currently installed version.
Every run also records the frozen checkout's commit, canonical upstream identity,
and working-tree state in `results/source.json`, including runs with no crashes.
Repositories hosted outside GitHub retain their credential-free remote URL in
reports and SARIF as well.
These fields appear in the report and its export. `recover RUN --refresh-reports`
can add this metadata to older runs from their saved source; it explicitly marks
that the metadata was collected after the original scan.
If report triage runs out of its allocated time, the scan is marked incomplete
and preserves every pending finding. The terminal summary shows how many reports
still need independent verification and prints a copyable `fbv3 triage` command.
Running that command again preserves the original scan status and reports the
retry's completion state separately.

`setup` builds the toolbox and prepares the toolchain. The first run downloads
several images; subsequent runs reuse them. The toolbox's private Docker Engine
stores its own toolchain images, so leave several GiB free in Docker's data
storage as well as in the selected workspace. Login prints a URL/code that you
open in your normal browser. One subscription is enough.
The source argument may also be an HTTPS Git URL. For example,
`./fbv3.sh scan https://github.com/zserge/jsmn.git --budget 20`
fetches the repository's current default branch into the run. Use `--revision`
to select a branch, tag, or full commit;
without `--revision`, FBv3 selects the remote default branch. The fetched commit
is retained with the report's source metadata. Git hooks and local Git
configuration are not used by this checkout operation. To include a Git
submodule, pass `--submodule deps/library=https://github.com/owner/library.git`.
Repeat this option for every dependency you select, including both parent and
child paths for nested submodules. FBv3 fetches exactly those HTTPS repositories
at their pinned commits; it does not follow other `.gitmodules` URLs. Task files
can express the same selection as a `repository_submodules` object mapping
relative paths to HTTPS URLs. The frozen source keeps each selected dependency's
independent Git metadata for later reproduction. `results/source.json`, the
saved reproduction environment, and Markdown reports also identify every
checked-out dependency by path, repository, commit, and working-tree state.
Uninitialized submodules are listed in `results/source.json` and the scan log,
with a `--submodule` suggestion when their declared URL can be used directly.
If the host CLI is already logged in and stores credentials in a file, use
`import-login codex` or `import-login claude` instead. Only the selected login
file is transferred through standard input; FBv3 verifies that it represents a
subscription and restores the previous container login if verification fails.
Use `import-login codex --from /path/to/auth.json` when the selected file is
stored somewhere else. This works in both launchers, including paths with
spaces or Unicode characters; credential contents never become command arguments.

If your account has approved Daybreak access, pass `--daybreak` to `scan`,
`check`, or `resume`. FBv3 then explicitly requests Daybreak on each Codex
invocation, including inside the toolbox. Local Codex preferences are otherwise
isolated from scans. For example:

```bash
./fbv3.sh scan targets/tinyexpr --backend codex --daybreak --budget 20
```

This option requires Codex CLI 0.163.0 or later and does not grant account
access. Preflight checks the CLI version; the provider checks eligibility for
the selected model and request. The setting is saved as
`agents.codex_daybreak` in the task. Security refusals still stop the entire
run immediately. See the [official CLI instructions](https://help.openai.com/en/articles/20001607-using-daybreak-in-codex-cli)
and [Daybreak access information](https://help.openai.com/en/articles/20001258-openai-daybreak-trusted-access).

## First run on Windows

Open PowerShell in `v3-agentic-research/` after starting Docker Desktop:

```powershell
.\fbv3.ps1 setup
.\fbv3.ps1 login codex
.\fbv3.ps1 doctor --smoke
.\fbv3.ps1 scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --budget 20 --duration 600 -o runs/first-scan
.\fbv3.ps1 open runs/first-scan
.\fbv3.ps1 findings runs/first-scan
```

Use PowerShell 5.1 or newer. If your local script policy requires signed or
trusted scripts, follow your organization's normal process for allowing the
checked-out `fbv3.ps1`. The launcher preserves arguments containing spaces and
maps Windows drive/UNC paths into the container workspace.
Windows can treat a WSL UNC checkout as a remote script under
[`RemoteSigned`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1).
Use the Bash launcher inside WSL, or run the PowerShell launcher from a checkout
approved under your Windows script policy.

## Workspaces and persistent data

The current host directory is mounted as `/workspace`. Paths in commands can
be relative to it, absolute host paths underneath it, or `/workspace/...` paths.
Choose a different root with `--workspace` **before** the command:

```bash
/path/to/v3-agentic-research/fbv3.sh --workspace /path/to/security-work scan my-library
```

PowerShell uses the same option. Files outside that workspace are rejected with
an actionable message; choose a workspace containing your source and output.
Follow-up commands printed by the toolbox retain the host launcher, selected
workspace, instance, and resource profile, so they can be pasted into a new
host terminal.
The source is copied into each run, so a saved finding can retain its exact
version. Reports appear directly in the host's `runs/` directory.
Paths inside a task JSON file resolve relative to that file, on both native
and portable installations. Moving a task together with its source, corpus,
and policy files therefore keeps the same configuration. Explicit command-line
source and output paths continue to resolve from the shell's working directory.
The first copy is independent of later checkout edits. Git worktrees and checked
out submodules retain their commit/tag metadata, while local hooks, credential
configuration, and transient Git operation files are omitted. Reftable references
are converted to portable Git references without losing the selected worktree's
HEAD or shared tags. A source directory without its own Git metadata stays
unversioned; it never inherits the enclosing workspace's repository identity.
Source symlinks
must stay within the selected tree. Existing FBv3 run directories are excluded,
so scanning `.` with output under `runs/` does not recursively copy old results.
`--budget` limits the whole scan in minutes, including preflight, agent stages and triage;
`--duration` limits the fuzzing stage per target in seconds. If no task or CLI
duration was specified, `--budget` also supplies that ceiling; FBv3 then shares
the remaining time across targets and reserves time for triage. Without either
option, the directed-stage default is 1,800 seconds per target. When the whole-run
budget expires, FBv3 stops its sessions and containers and preserves a partial
report. Use `triage RUN_DIR` later to finish saved crashes without rerunning the hunt.
The terminal summary counts planned functions that have not completed analysis,
pending verification/PoCs, and unfinished report checks. Its next-step commands
choose `resume` for remaining hunt work and `triage` for saved crash evidence.
Use `cancel RUN_DIR` from another terminal to request a graceful stop and wait
up to 30 seconds for the saved reports. It signals only the recorded scan owner
after checking its process identity in the original toolbox. `--wait 0` returns
immediately; `watch RUN_DIR` shows the remaining cleanup.
The same commands monitor and cancel a later `triage RUN_DIR` operation.
They also monitor and cancel `collect-crashes RUN_DIR`; an interrupted replay
keeps its input and partial log pending for the next collection.
Its live agent and operation timer are shown separately from the original
scan's completed/incomplete status. Cancellation preserves that scan status
and publishes the evidence gathered by the interrupted retriage.
If the report lists raw inputs awaiting replay, run
`collect-crashes RUN_DIR --budget 20` first. It also recovers the final crash
files left by stopped fuzzers and agent sessions, verifies the saved runtime,
and creates pending finding packages without requiring an agent login.
Add `--workers 4` to replay up to four inputs concurrently (default 1, maximum 8).
The saved resource profile still limits each container.
Collection reports attempted and completed replays separately. A remaining or
interrupted replay produces a nonzero exit status; rerunning the command resumes
from preserved evidence. The live page shows completion counts during collection.

If the orchestrator disappears after a host restart or forced termination, run
`recover RUN_DIR`. It acquires the scan's ownership lock, stops recorded agent
process groups only when their original process identity still matches, removes
that run's labeled containers, and writes the retained results as `incomplete`.
Then `resume RUN_DIR` can continue from accepted builds. A live scan cannot be
recovered. For an older or moved run without verifiable process ownership, stop
its original process first and use `recover RUN_DIR --force`; this never sends
signals to an unverified process.
Report metadata is published by atomic replacement. If the run finished but
report generation was interrupted, `recover RUN_DIR` regenerates Markdown,
HTML, SARIF and JSON from the saved database without restarting agents. A
report-writing failure marks delivery incomplete; successful recovery restores
the original scan outcome. Use `--refresh-reports` to explicitly regenerate
reports after updating FBv3.
Interrupted crash-evidence copies are also retryable. Recovery keeps their
earlier partial reports in history and finishes the input, runtime, and replay
bundle before treating report delivery as complete.

Use `resume RUN_DIR --budget 20 --duration 600` to continue fuzzing in a new
run. It reuses the saved source, accepted builds, coverage builds, harnesses,
and accumulated global/PoC corpus. The new report links to its parent run.
Prebuilt harness sources retain their common directory layout. Set
`prebuilt[].harness_root` when a specific source root must survive continuation;
same-named files in different directories remain distinct in evidence bundles.
Source-generated targets are accepted only after address, coverage, and every
requested sanitizer build succeeds. Compiler diagnostics from any required
build return to the agent for repair within the configured round and time
budgets. An integrated harness can repair its `build.sh` as well as its source;
the accepted recipe is retained with the target and survives continuation.
FBv3 does not silently substitute ASan for a missing selected sanitizer.
For a prebuilt target, directed and legacy modes require `--coverage-build`.
An older saved source run can rebuild with `resume RUN_DIR --restart`; a user
who only has a runnable binary can explicitly choose `--mode baseline`.
If directed coverage export fails at runtime, the scan preserves its evidence
and reports `incomplete` with the coverage error instead of presenting a
symbols-only hunt or missing final snapshot as completed.
When the exact source and target binary have completed analyses and the saved
inputs still produce measurable coverage, automatic planning starts with the
remaining functions instead of repeating seed and mapper sessions. Use
`--set directed.planning_mode=model` to request fresh model planning.
`--target LOGIC_GROUP` chooses individual targets and `--dry-run` prints the
resolved continuation task. Add `scan ... --corpus DIR` to start a new hunt
with your own seeds; repeat the flag to import multiple directories. Seed
contents are copied and deduplicated without modifying their originals.
Targets that ship `<binary>.dict` automatically use that dictionary with
libFuzzer or AFL++. AFL++ receives later generated seeds through a numbered
peer queue and copies its discovered queue back into the saved corpus. This
keeps directed inputs usable during the hunt and preserves engine discoveries
for continuation. Both engines can start before model-generated seeds arrive.

Before a scan or continuation starts, FBv3 checks the filesystem containing
the selected output directory. With less than 256 MiB available it exits
before starting agents or preparing images. This is a minimum reserve;
source builds and saved reproduction files normally need several GiB.
During a scan, FBv3 monitors the same filesystem and stops owned work if less
than 128 MiB remains. It releases an 8 MiB finalization reserve and records
the storage failure as incomplete. Coverage replay merges LLVM profiles online
so large saved corpora do not require one full profile per input.
`doctor` also shows the available workspace space. After freeing space, use
`recover RUN` for an interrupted scan, then `resume RUN` to continue it.
When a builder image supplies a Git checkout, FBv3 probes whether the output
filesystem can preserve Unix executable bits. On filesystems such as a WSL
Windows-drive mount without metadata support, it adjusts only the copied
checkout's `core.filemode` setting. Git still checks every tracked file's
contents; ordinary Linux filesystems retain executable-mode checks.

Use `compare OLD_RUN NEW_RUN` to compare observed findings, current verification
status, and coverage after a continuation or a new source revision. Either
argument can be an exported report archive; the comparison runs offline.
`--json` includes the located sanitizer signatures, recursion cycles, or reviewed
upstream issue text hashes that connected each group. A finding absent from the newer scan remains
unresolved; use its reviewed reproducer with `verify-fix` to test a candidate fix.

If the run stopped during initial integration and has no accepted executable,
`resume` restarts its original source stages. The newest saved build attempt is
supplied as a draft, including compiler feedback when available. It is rebuilt
and checked under the current gates. `resume RUN_DIR --restart` requests this
behavior even when an accepted build exists; it cannot be combined with
`--target`. The parent run and its evidence remain available.

Each instance has named Docker volumes for its login state and private image
cache. `stop` stops the service; `start` restarts it. `down` removes the service
and network while retaining those volumes and your host files. Use
`--instance another-name` for a separate workspace/account/cache. An instance
cannot silently switch to a different workspace while a scan is running.
`setup` also checks active toolbox commands, including analysis or report work
that temporarily has no running build/fuzzer container. Finish or cancel that
work before replacing the instance.

```bash
./fbv3.sh runs
./fbv3.sh dashboard runs
./fbv3.sh open runs/YOUR_RUN
./fbv3.sh open runs/YOUR_RUN --live
./fbv3.sh summary runs/YOUR_RUN
./fbv3.sh watch runs/microtar
./fbv3.sh export runs/microtar -o microtar-reports.tar.gz
./fbv3.sh verify-bundle microtar-reports.tar.gz
./fbv3.sh unpack microtar-reports.tar.gz -o extracted/microtar
./fbv3.sh verify-report microtar-reports.tar.gz
./fbv3.sh findings microtar-reports.tar.gz
./fbv3.sh reproduce microtar-reports.tar.gz --finding FINDING_ID -o reproductions/microtar
./fbv3.sh minimize microtar-reports.tar.gz --finding FINDING_ID --timeout 120 -o minimizations/microtar
./fbv3.sh verify-fix microtar-reports.tar.gz --finding FINDING_ID --patch candidate.diff -o fix-verifications/microtar
./fbv3.sh disclosure runs/microtar FINDING_ID --verification fix-verifications/microtar
./fbv3.sh status
./fbv3.sh logs --tail 100
./fbv3.sh stop
```

`open RUN` opens the saved summary in your host browser; add `--live` for current
progress or `--report` for the detailed report. It works while the toolbox is
stopped and resolves relative paths inside `--workspace`. Use `--print` on a
headless machine to get the absolute page path.

`dashboard runs` creates `runs/fbv3-dashboard.html`, an offline workspace index
with search and filters for active hunts, ready reports, and findings that need
review or a response to maintainer feedback. Each row opens the saved run's
report. Regenerate the page to refresh its snapshot; use `--json` for the same
index in scripts or `-o FILE.html` to choose another location. `--budget MINUTES`
bounds generation across the workspace (20 by default). If it expires, the
previous dashboard remains intact.

`reproduce` accepts an exported archive, a saved run, or one finding directory.
For one recipient finding, use `export RUN --finding FINDING_ID -o finding.tar.gz`;
this retains its source and reproduction evidence while avoiding the extraction
of unrelated campaign files. Keep the full export for experiment review.
You can inspect an exported `.tar.gz` directly with `view ARCHIVE --report`
or `view ARCHIVE --json`. The archive is verified first. `view ARCHIVE --html`
unpacks it into a new sibling `*-extracted` directory so its evidence links
continue to work offline. It never replaces an existing extracted directory.
`findings` accepts those same inputs and explains every current submission gate
without an agent login. Report archives are verified before inspection.
`reproduce` and `minimize` accept `--budget MINUTES` (20 by default) for the
whole operation, including archive and evidence checks. `--timeout SECONDS`
still bounds the individual execution or minimizer. An unfinished minimization
keeps its candidate and logs without publishing it as a verified smaller input.
`export`, `verify-bundle`, `verify-report`, `findings`, `history`, and `compare` use the same whole-operation
budget. Increase it for large source/runtime archives. An interrupted export
never publishes a partial destination archive.
It needs Docker but no agent subscription. By default it checks the saved input
and reviewed reproducer, extracts the exact source snapshot, rebuilds in a fresh
container, and compares the sanitizer class and located fault with the report.
Use `--harness` to replay the original fuzzer, `--timeout SECONDS` to bound the
execution, or `--image IMAGE --allow-image-change` to test an explicitly recorded
replacement toolchain. All build files, full output, and `reproduction.json`
remain in the selected output directory. The same command works through
`fbv3.ps1` on Windows.

For an offline transfer, save the exact runner and toolchain images alongside
the report, copy both directories to the destination workspace, then load them:

```bash
./fbv3.sh export-images microtar-reports.tar.gz --finding FINDING_ID -o image-bundles/microtar
./fbv3.sh import-images image-bundles/microtar
./fbv3.sh reproduce microtar-reports.tar.gz --finding FINDING_ID -o reproductions/offline
```

The image bundle contains a streamed gzip Docker archive and a SHA-256 manifest.
Export also works for a completed scan with no findings. Use
`--compression none` when an uncompressed archive is required; existing
`images.tar` bundles remain supported. It carries
only content-addressed `fbv3-evidence` image tags; importing checks the archive
before loading it, then verifies each image's execution content. Current
reports find these aliases automatically even when Docker's image store changes
the image ID. Older reports without a content fingerprint can use the printed
alias with `reproduce --image ALIAS --allow-image-change`, which records both
identities. Image bundles may be large and are kept outside the code checkout's
tracked files, along with other default reproduction directories.

Run `setup` again after updating the checkout to rebuild the toolbox. Credentials
and images remain in their volumes. `shell` opens an interactive toolbox shell;
`engine IMAGE_COMMAND...` addresses its private Docker Engine.
Ordinary commands reuse the existing service even if its image tag was rebuilt
elsewhere and print a notice when that image differs from the running container.
`setup` refuses to replace a running instance while its private
engine has active FBv3 jobs; finish those jobs before applying an update.

The toolbox pins its base-image digests, subscription CLI versions, and Python
packages. `requirements-toolbox.txt` and `docker/requirements-*.txt` include
SHA-256 hashes and are installed with pip's hash-checking mode. Maintainers can
regenerate the runtime lock with the command in its header, then rebuild the
Docker `test` stage and run its complete ordinary test suite before updating
the shipped lock. Native Python installs continue to use the compatibility
ranges in `pyproject.toml`.

The toolbox needs Docker's privileged mode to run nested containers. It does
not mount the host Docker socket or expose a Docker TCP listener. The launchers
select `small` when Docker has less than 8 GiB or two CPUs. Otherwise they use
`standard`, with an 8 GiB/2 CPU maximum and 4 GiB/2 CPU ceilings on nested jobs.
They reserve memory outside the toolbox. Set
`FBV3_MEMORY`, `FBV3_CPUS`, `FBV3_DOCKER_MEMORY_MB`, and `FBV3_DOCKER_CPUS` before
starting it to change these limits. The nested-job settings are upper bounds;
a task asking for less memory or CPU keeps its smaller limit. `FBV3_IMAGE`, `FBV3_WORKSPACE`, and
`FBV3_INSTANCE` can also be supplied as environment variables.

## Small computers

Use the same commands and report format on a machine with fewer resources:

```bash
./fbv3.sh --profile small setup
./fbv3.sh --profile small resources
./fbv3.sh --profile small doctor --no-agent --smoke
./fbv3.sh --profile small scan targets/tinyexpr --budget 20 -o runs/tinyexpr
```

On Windows, replace `./fbv3.sh` with `.\fbv3.ps1`. The default `auto` selection
also chooses this profile on smaller Docker installations. An existing toolbox
keeps its configuration; use `--profile small setup` after its jobs finish to
apply the profile, or choose another `--instance`.

`small` caps the toolbox at 3 GiB and one CPU, reduces that further when Docker
has only 2 GiB, and uses at most 1 GiB for each nested job. Builds receive a
one-job parallelism limit, one agent session runs at a time, and one live fuzzer consumes
both ordinary seeds and directed PoC seeds. Review, repeated reproduction,
upstream triage, and report preservation still run. The resolved task records
the profile and limits; `resources --json` shows the effective allocation.
LLVM profile merging and coverage export also use one worker, so a large host's
CPU count does not make those tools exceed a small container's memory budget.
Some large coverage mappings still need more memory: the retained ImageMagick
validation target exports successfully with a 1 GiB job, while a 512 MiB job
is OOM-killed. An export terminated by SIGKILL reports an infrastructure hint;
increase the job allocation and resume without disabling instrumentation.
The small profile requests at most 512 MiB RSS. Forked libFuzzer divides three
quarters of the actual container memory between its coordinator and workers;
the default 768 MiB container with one worker therefore uses a 288 MiB limit
per process. This leaves room for RSS growth between libFuzzer's periodic
checks. During fuzzing, ASan's quarantine is capped at one eighth of that
process budget (at most 256 MiB); the small default is 36 MiB. This reduces
the retained history for delayed use-after-free detection while allowing the
coordinator to keep running. Independent reproduction and triage retain the
normal sanitizer settings. The independent smoke check also honors a smaller
workspace or explicitly configured RSS limit and records the applied limit.
An explicit libFuzzer/ASan out-of-memory stop is a `resource_limit` harness
result, not a confirmed crash. The generator is asked to reduce its own scratch
allocation overhead while retaining the complete target input and sanitizer
checks. The source-cited whole-program API analysis can be reused during a
harness repair, provided the exact saved source still matches.

Two GiB assigned to Docker is the minimum launcher configuration for lightweight
targets. Larger C++ projects can still exceed these limits. Use a larger Docker
allocation or move the saved task/source to a stronger Linux worker, then bring
back the exported report. Interrupted runs retain their evidence and can be
continued with `resume` or `triage`. Allow at least 10 GiB of free disk for a
lightweight first run. A clean jsmn acceptance used about 4.7 GB for the toolbox
and nested Docker images alone; larger toolchains, source snapshots, builds,
and retained reports need more. `doctor` checks available workspace space.
`cancel RUN` also interrupts independent source builds and coverage probes;
their partial compiler logs remain available in the saved run.

Report extraction checks the destination filesystem for case and Unicode-name
aliases before writing any archive members. Native Windows extraction also
rejects device names, alternate data streams, and other names that Windows
would reinterpret. If an unchanged source snapshot needs incompatible paths,
unpack or reproduce it through the Linux toolbox on a compatible filesystem;
the original report archive remains intact.

Native Linux users can run `fbv3 --profile small scan SOURCE --budget 20`.
The same global option works with `doctor`, `resources`, `reproduce`, and
`minimize`. A task file may set `"resource_profile": "small"`; the profile is a
ceiling and preserves stricter task limits. `FBV3_RESOURCE_PROFILE=small` applies
it to all native commands. `FBV3_SETUP_MEMORY_MB` controls the initial toolbox
image-build ceiling (1024 MiB for `small`, 4096 MiB for `standard`). The launchers
use Buildx resource controls when available and otherwise use Docker's bounded
classic builder.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `docker` or Compose is missing | Install/start Docker Desktop, or install Docker Engine and its Compose v2 plugin. |
| Windows Docker reports a platform mismatch | Switch Docker Desktop to Linux containers. |
| Toolbox does not become healthy | Read `logs --tail 100`; check Docker's memory/disk allocation and whether privileged containers are allowed. |
| A path is outside the workspace | Use `--workspace` with a common parent of the source and output paths. |
| Instance belongs to another workspace | Reuse that workspace, select another `--instance`, or run `down` before moving the instance. |
| Agent login fails | Run `login codex` or `login claude` again, then `doctor`. Login state belongs to this toolbox instance. |
| Scan stopped: security refusal | The provider declined a request. FBv3 stops immediately, retains the original response and existing evidence, and exits unsuccessfully. Review the saved session and resolve account access with the provider before starting another run. |
| A build needs downloads | Add `--allow-build-network` for that target. |
| macOS amd64 execution is slow | Check Docker Desktop's supported virtualization/emulation settings, or use an x86-64 Linux worker. |

The native Python installation remains available for Linux users who already
have Docker and the subscription CLIs configured. Both installations produce
the same report format and portable reproduction packages.
