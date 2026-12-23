<!-- SPDX-License-Identifier: Apache-2.0 -->
<div align="center">

# FuzzingBrain — All You Need Is a Fuzzing Brain

FuzzingBrain is an open-source Cyber Reasoning System (CRS) for LLM-assisted
fuzzing of C/C++ and Java projects. It combines coverage-guided testing with the
OSS-Fuzz toolchain.

<img src="https://img.shields.io/badge/Docker-Required-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker">
<img src="https://img.shields.io/badge/License-Apache_2.0-green?style=for-the-badge" alt="License">

*Developed in collaboration with **AISLE** and **Cohere**.*

[Source code](https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain) | [AIxCC paper](https://arxiv.org/abs/2509.07225) | [FBv2 paper](https://arxiv.org/abs/2605.21779) | [C Dataset](https://huggingface.co/datasets/Kitxuuu/AIXCC-C-Challenge) | [Java Dataset](https://huggingface.co/datasets/Kitxuuu/AIXCC-Java-Challenge)

</div>

---

**For maintainers.** [FBv3](v3-agentic-research/README.md) reports measured
coverage and records the evidence behind each finding. A crash alone is
insufficient. The [reporting policy](v3-agentic-research/docs/upstream-policy.md)
requires independent reproduction, a security impact review and upstream checks
before a finding is marked reportable.

**For researchers.** The team placed fourth in the 2025 DARPA AIxCC finals. The
[competition paper](https://arxiv.org/abs/2509.07225) describes the [original
system](#legacy-v1) and its automated patching results. It found 28
vulnerabilities in C and Java projects and patched 14. See [datasets](#datasets)
and [citation](#citation).

**中文简介**　FuzzingBrain 是一个用大模型辅助模糊测试的开源网络推理系统（CRS）。维护者可以通过 [FBv3 中文指南](v3-agentic-research/docs/architecture.md) 了解如何查看 C/C++ 和 Java 项目的运行报告。研究自动化漏洞修复的读者可参阅 [AIxCC 竞赛论文](https://arxiv.org/abs/2509.07225) 和[竞赛版源码](#legacy-v1)。

## Two systems in this repository

| | **FBv3** (current) | **FBv2** (repository root) |
| --- | --- | --- |
| what it needs | a C/C++ or Java source tree | a target with a fuzz harness already |
| the harness | **it writes and builds its own** | yours, or OSS-Fuzz's |
| targets | C/C++ and JVM repositories, OSS-Fuzz or not | OSS-Fuzz projects |
| model backend | a **Claude/ChatGPT subscription** or an existing local model service | metered API keys |
| runtime | native Python **3.11+** | `uv` provisions Python **3.13** |
| where | [`v3-agentic-research/`](v3-agentic-research) | this directory |

Start with [FBv3](#quick-start--fbv3-agent-mode) for the current workflow or see the [FBv2 prerequisites](#prerequisites-fbv2) for the earlier system.

## Quick start — FBv3 (agent mode)

Windows, macOS, and Linux users can use the
[portable Docker toolbox](v3-agentic-research/docs/portable.md). It packages
the runtime and agent CLIs, retains logins and build caches, and writes reports
directly into the chosen host workspace. The [worked examples](examples/fbv3/README.md) cover a pinned C scan, a Maven project, and offline report delivery. The native installation follows.
From a checkout, run `./fbv3.sh setup`, `./fbv3.sh login codex`, and
`./fbv3.sh scan https://github.com/zserge/jsmn.git --budget 20` in `v3-agentic-research/`.
Windows PowerShell uses `.\fbv3.ps1` with the same arguments. Run
`doctor --no-agent --smoke` to verify the real compiler and fuzzer before a hunt.
The [verification and upstream-feedback guide](v3-agentic-research/docs/upstream-policy.md)
explains the strict report gates and retained history; the
[testing guide](v3-agentic-research/docs/testing.md) covers reproducible release checks.

The subscription workflow uses a logged-in agent CLI. Native FBv3 runs
`claude` and `codex` as your user; the toolbox keeps their login state in its
persistent home volume. The optional `import-login` command transfers only the
selected login file through standard input. API-key variables are removed from
reasoning sessions so the CLIs cannot fall back to metered billing.
For a model server already running on your own computer, use
[`--backend local`](v3-agentic-research/docs/local-models.md). Java projects use
the [Jazzer/JVM workflow](v3-agentic-research/docs/jvm.md), with the same independent
reproduction and report checks.

**1. Log in to an agent CLI.** Install the CLI for your subscription and complete its login. Select it for a scan with `--backend codex` or `--backend claude`.

```bash
npm i -g @anthropic-ai/claude-code && claude      # then /login  (Claude Pro/Max)
npm i -g @openai/codex            && codex login  #             (ChatGPT Plus/Pro)
```

**2. FBv3** (Python 3.11+, and Docker usable without `sudo`):

```bash
git clone https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain.git
cd afc-crs-all-you-need-is-a-fuzzing-brain/v3-agentic-research
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
fbv3 doctor
```

**3. Run it** on a repository nothing has ever fuzzed. No image, no task file,
no existing fuzz target: an agent writes the `build.sh` and the harness, a
reviewer runs inputs through the candidate, and then the bug hunt goes through
it. This is the run that found microtar's stack-buffer-overflow, about 27
minutes:

```bash
git clone https://github.com/rxi/microtar
fbv3 scan ./microtar --lg-entry mtar_read_header \
    --duration 900 -o runs/microtar

cat runs/microtar/report.md
```

It checks the logins, the images and the paths first -- and builds the small
workspace image the agents' tools run in, once -- then refuses to start if
anything is missing, so a run never spends on a setup that was going to fail.
(`fbv3 check` is that preflight on its own, without the run.)

On an OSS-Fuzz project instead (`docker pull gcr.io/oss-fuzz/libyaml` first):

```bash
fbv3 run --project libyaml --image gcr.io/oss-fuzz/libyaml --language c \
    --max-lgs 1 --duration 900 -o runs/libyaml
```

The report is the point: it names the harness the agent wrote, every hypothesis
the finder raised with the verifier's answer to it -- including the rejected
ones, which say what was examined and why it was set aside -- and every crash
with the input that causes it. Nothing is reported that has not crashed a real
build.

Reproduced crashes now enter triage automatically. Each candidate gets a
maintainer-style report, a harness review, and an attempt to reproduce the same
fault through a production CLI or a minimal application. Keep the whole
`results/` directory: it contains the source snapshot, tested binaries, crash
inputs, metadata, complete logs, and replay scripts. Only independently
reproduced findings are marked `confirmed`; FBv3 does not submit reports upstream.

**Full documentation, including the one-subscription setup, the agent
roles, the harness principles and what it found on repositories it had never
seen: [`v3-agentic-research/README.md`](v3-agentic-research/README.md).**

---

## Prerequisites (FBv2)

| Requirement | Notes |
|---|---|
| **Docker** | Running, and your user able to run containers (`docker ps` without `sudo`) |
| **Python** | Not required up front — `uv` fetches the version in `.python-version` (3.13), so the run does not depend on whatever `python3` happens to be first on `PATH` |
| **One LLM API key** | Anthropic, OpenAI, or Google Gemini |
| **Linux** | Recommended; OSS-Fuzz builds are happiest there |
| **Disk** | Tens of GB. An OSS-Fuzz build tree is several GB per target and large projects (wireshark, freerdp) transiently need far more |

## Setup

```bash
git clone https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain.git
cd afc-crs-all-you-need-is-a-fuzzing-brain

./setup.sh            # uv, venv on Python 3.13, dependencies, .env
$EDITOR .env          # add at least one API key
```

`setup.sh` is safe to re-run. PostgreSQL and Redis are started in containers
on the first run if they are not already reachable at the URLs in `.env`.

## Run

One entry point, one JSON task file:

```bash
./venv/bin/python -m fuzzingbrain.main --config examples/aixcc/cu-delta-05.json --budget-limit 20
```

Every field of the task file is also a flag, and a flag overrides the file
(`--help` lists them). `--check` validates the task and stops before doing any
work. [`examples/aixcc/`](examples/aixcc) holds two real task files, one delta
scan and one full scan.

Nothing is reported that has not crashed a real build: every candidate input is
executed against the built fuzzer and kept only if the sanitizer fires.

> **Pick a build-ready target.** The fuzzer has to build before any bug hunting
> starts, and a target that built last month may not build today: an OSS-Fuzz
> recipe that clones a dependency at `master` picks up whatever is there now.
> Check the build logs first when a run reports nothing — a failed build and a
> clean scan do not look alike there, but they can in a summary.

## How it works

```
target ─▶ analyze ─▶ build fuzzers ─▶ logic group planning ─▶ vh-generate
                                                                  │
   report ◀─ verify ◀─ triage ◀─ poc ◀─ vh-verify ◀──────────────┘
```

A scan partitions the codebase into logic groups, reasons about vulnerability hypotheses
(potential vulnerabilities), constructs candidate PoC inputs, and verifies every
crash before it is reported.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Model check failed … no API key for <provider> in .env` | Add that provider's key to `.env`; the run refuses to start without the keys its models need |
| Fuzzer build fails immediately | The target doesn't match its OSS-Fuzz build script; pin `target_commit`, or pick a build-ready target |
| `docker: permission denied` | Add your user to the `docker` group, or run with sufficient privileges |
| Wrong Python in `venv/` | Re-run `./setup.sh`; `rm -rf venv` first if it is wedged |
| Delta scan finds nothing in under a second | No call graph, so the diff maps to no functions. Set `analysis.prebuild_graph_dir` (see [`examples/aixcc-challenges/`](examples/aixcc-challenges/)) |
| Want to reset infra | `docker rm -f fuzzingbrain-postgres fuzzingbrain-redis` (data stays in their volumes) |

## Development

```bash
./setup.sh
./venv/bin/python -m pytest tests/
```

## Datasets

- **C Challenges**: [Kitxuuu/AIXCC-C-Challenge](https://huggingface.co/datasets/Kitxuuu/AIXCC-C-Challenge)
- **Java Challenges**: [Kitxuuu/AIXCC-Java-Challenge](https://huggingface.co/datasets/Kitxuuu/AIXCC-Java-Challenge)

## Legacy (v1)

The original AIxCC competition system — Go services plus a Python strategy
engine (`crs/`, `static-analysis/`, `competition-api/`, `task_builder/`) — was
removed from the working tree once v2 superseded it. It remains available in
full at the [`v1-final`](https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain/tree/v1-final) tag, kept for reproducibility of
the paper results:

```bash
git checkout v1-final
```

## Citation

The AIxCC project paper documents the competition system. The [FBv2 paper](https://arxiv.org/abs/2605.21779) covers the later FBv2 work, while the [software-security survey](https://doi.org/10.1145/3769082) is broader background.

```bibtex
@misc{sheng2025needfuzzingbrainllmpowered,
  title={All You Need Is A Fuzzing Brain: An LLM-Powered System for Automated Vulnerability Detection and Patching},
  author={Ze Sheng and Qingxiao Xu and Jianwei Huang and Matthew Woodcock and Heqing Huang and Alastair F. Donaldson and Guofei Gu and Jeff Huang},
  year={2025},
  eprint={2509.07225},
  archivePrefix={arXiv},
  primaryClass={cs.CR},
  url={https://arxiv.org/abs/2509.07225},
}

@article{10.1145/3769082,
  author = {Sheng, Ze and Chen, Zhicheng and Gu, Shuning and Huang, Heqing and Gu, Guofei and Huang, Jeff},
  title = {LLMs in Software Security: A Survey of Vulnerability Detection Techniques and Insights},
  year = {2025},
  publisher = {Association for Computing Machinery},
  volume = {58},
  number = {5},
  url = {https://doi.org/10.1145/3769082},
  doi = {10.1145/3769082},
  journal = {ACM Comput. Surv.},
}
```

---

<div align="center">
<sub>Built with determination and caffeine</sub>
</div>
