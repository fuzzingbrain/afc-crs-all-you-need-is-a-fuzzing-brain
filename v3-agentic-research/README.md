# FuzzingBrain v3

**Give FBv3 a C/C++ or Java repository. Get independently verified bug reports.**

FBv3 studies the program, selects public input surfaces, builds and reviews fuzz
harnesses, explores the reachable code, and checks each crash against real
production usage and the upstream security contract. Every run keeps its source
revision, reproduction files, logs, and reports. Use Claude Code or Codex through
your subscription, or run an open model on your own computer.

## Start here

You need **Git, Docker, and a model backend**. The subscription setup is below;
for inference entirely on your own computer, follow [local models](docs/local-models.md).
That workflow connects to your existing Qwen, Kimi, or MiniMax server, with a
streaming tool-call check before scanning. You provide the API URL and loaded
model ID; FBv3 does not download weights or manage the inference server.
The Docker toolbox installs Python, both agent CLIs, and the Linux toolchain.
Use Docker Desktop in Linux-container mode on Windows/macOS, or Docker Engine
with Compose v2 on Linux. Lightweight projects can use the automatic small
profile with 2 GiB assigned to Docker. Allow at least 10 GiB of free disk for a
lightweight first run; larger projects need more memory and disk.
Apple Silicon works through `linux/amd64` emulation.

Clone the toolbox and its worked examples. These commands work in a terminal or
Windows PowerShell:

```sh
git clone --depth 1 --filter=blob:none --sparse https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain.git fbv3
git -C fbv3 sparse-checkout set v3-agentic-research examples/fbv3
cd fbv3/v3-agentic-research
```

**macOS / Linux**

```sh
./fbv3.sh setup
./fbv3.sh login codex
./fbv3.sh doctor --smoke
./fbv3.sh scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --budget 20 --duration 600 -o runs/first-scan
```

**Windows PowerShell**

```powershell
.\fbv3.ps1 setup
.\fbv3.ps1 login codex
.\fbv3.ps1 doctor --smoke
.\fbv3.ps1 scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --budget 20 --duration 600 -o runs/first-scan
```

Use `login claude` instead if that is your subscription. If the selected CLI is
already logged in on the host, try `import-login codex` or `import-login claude`;
otherwise the toolbox login is saved for later runs. Public repository scans do
not require GitHub login. The first setup downloads toolchain images; later runs
reuse them. See [portable setup and troubleshooting](docs/portable.md) for
workspace paths, PowerShell script policy, proxy settings, and small computers.

`--budget 20` limits the whole scan to 20 minutes. `--duration 600` allows up to
10 minutes of fuzzing per target. To scan your project, replace the URL with its
HTTPS repository or a local directory inside the workspace. Omit `--revision`
to select its current default branch. Choose a new `-o` directory for each run.

## Follow the work

While the scan runs, use `open runs/first-scan --live` to open its local page. It refreshes
automatically and shows the selected entry points, current task, active agents,
time left for the scan and each session, measured coverage trends, and findings.
The terminal prints the same progress and the absolute
report paths. From another terminal:

```sh
./fbv3.sh open runs/first-scan --live
./fbv3.sh watch runs/first-scan --live
./fbv3.sh summary runs/first-scan
```

On Windows, replace `./fbv3.sh` with `.\fbv3.ps1`. A stopped run keeps its work:
use `resume runs/first-scan --budget 20 -o runs/continued` to continue it. A provider
security refusal stops the run immediately and preserves the evidence.

## Read and deliver a bug report

The output directory contains `report.md`, `report.html`, `summary.html`,
`result.json`, and the complete `results/` evidence directory. Each finding has
its own report, crash inputs, build/replay scripts, source locations, sanitizer
logs, upstream links, and a clear **reportable / needs review / held / resolved** decision.
A crash is reportable only after independent reproduction, a source-cited review
of attacker control and practical security impact, and the upstream checks pass.
Confirmed issues already known upstream are held with their existing links.
An incomplete scan or a run with no findings is shown as
such.

```sh
./fbv3.sh open runs/first-scan
./fbv3.sh findings runs/first-scan
./fbv3.sh export runs/first-scan -o first-scan-reports.tar.gz
./fbv3.sh verify-bundle first-scan-reports.tar.gz
```

To prepare one submission, use `export RUN --finding FINDING_ID --require-reportable
-o finding.tar.gz`. The archive keeps everything needed to inspect and reproduce
that finding. Inside `results/findings/<id>/`, use `issue.md` as the maintainer
submission draft and `report.md` for the full verification history. A [fillable Markdown template](../examples/fbv3/bug-report-template.md) is also available. FBv3 does
not automatically publish issues or contact maintainers.

## More workflows

- [Worked examples: C scan, Maven scan, and offline report delivery](../examples/fbv3/README.md)
- [Java/JVM with Jazzer](docs/jvm.md)
- [Portable installation, resource limits, and troubleshooting](docs/portable.md)
- [Complete workflow and configuration reference](docs/reference.md)
- [Runtime context guidance and measured results](docs/context-guidance.md)
- [Upstream verification policy and maintainer feedback](docs/upstream-policy.md)
- [Testing and real-project acceptance](docs/testing.md)

Run `./fbv3.sh --help` for launcher commands and `./fbv3.sh scan --help` for scan
options. For a native Linux installation, use the [reference](docs/reference.md).
