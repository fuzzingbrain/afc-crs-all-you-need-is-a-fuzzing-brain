# Testing FBv3

Run the unit suite from `v3-agentic-research/`:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q
```

The default suite excludes tests that start real Docker containers or paid-for
subscription sessions. The portable launcher tests execute Bash and PowerShell
when those shells are installed. Set `FBV3_TEST_BASH` or
`FBV3_TEST_POWERSHELL` to require a particular executable; a missing explicitly
selected shell fails the test instead of silently skipping it.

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
of a live container. A debugger regression probes the real zlib entry through
the analysis-image fallback when its pinned builder lacks gdb. The suite also builds and runs zlib with the `small`
profile and checks that compiler parallelism respects its one-CPU limit:

```bash
docker build -f docker/test-zlib.Dockerfile -t fbv3-test-zlib .
FBV3_TEST_IMAGE=fbv3-test-zlib python -m pytest -q -m docker
```

The first integration run builds the workspace image if necessary. Later runs
reuse it. The tests cap each container and remove only containers carrying
their own run labels. To use an existing compatible OSS-Fuzz zlib image, set
`FBV3_TEST_IMAGE` and, if its harness has a different location,
`FBV3_TEST_OVERLAY`.
An explicitly selected image must be available; otherwise the integration
suite fails instead of reporting an entirely skipped successful run.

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

The repository's GitHub Actions workflow runs launcher checks on Windows,
macOS, and Linux, explicitly exercises Windows PowerShell 5.1 and the macOS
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
