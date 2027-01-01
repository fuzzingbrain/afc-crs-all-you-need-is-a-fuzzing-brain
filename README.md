<!-- SPDX-License-Identifier: Apache-2.0 -->
<div align="center">

# FuzzingBrain — All You Need Is a Fuzzing Brain

FuzzingBrain is an open-source Cyber Reasoning System (CRS) for LLM-assisted
fuzzing of C/C++ and Java projects. It combines coverage-guided testing with the
OSS-Fuzz toolchain.

<img src="https://img.shields.io/badge/Docker-Required-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker">
<img src="https://img.shields.io/badge/License-Apache_2.0-green?style=for-the-badge" alt="License">

*Developed in collaboration with **AISLE** and **Cohere**.*

[FBv3 Documentation](https://fuzzingbrain.github.io/docs/) | [Source code](https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain) | [AIxCC paper](https://arxiv.org/abs/2509.07225) | [FBv2 paper](https://arxiv.org/abs/2605.21779) | [C Dataset](https://huggingface.co/datasets/Kitxuuu/AIXCC-C-Challenge) | [Java Dataset](https://huggingface.co/datasets/Kitxuuu/AIXCC-Java-Challenge)

</div>

---

**For maintainers.** [FBv3](https://fuzzingbrain.github.io/docs/) reports measured
coverage and records the evidence behind each finding. A crash alone is
insufficient. The reporting policy
requires independent reproduction, a security impact review and upstream checks
before a finding is marked reportable.

**For researchers.** The team placed fourth in the 2025 DARPA AIxCC finals. The
[competition paper](https://arxiv.org/abs/2509.07225) describes the [original
system](#legacy-v1) and its automated patching results. It found 28
vulnerabilities in C and Java projects and patched 14. See [datasets](#datasets)
and [citation](#citation).

**中文简介**　FuzzingBrain 是一个用大模型辅助模糊测试的开源网络推理系统（CRS）。维护者可以通过 [FBv3 文档](https://fuzzingbrain.github.io/docs/) 了解如何查看 C/C++ 和 Java 项目的运行报告。研究自动化漏洞修复的读者可参阅 [AIxCC 竞赛论文](https://arxiv.org/abs/2509.07225) 和[竞赛版源码](#legacy-v1)。

## Two systems in this repository

| | **FBv3** (current) | **FBv2** (repository root) |
| --- | --- | --- |
| what it needs | a C/C++ or Java source tree | a target with a fuzz harness already |
| the harness | **it writes and builds its own** | yours, or OSS-Fuzz's |
| targets | C/C++ and JVM repositories, OSS-Fuzz or not | OSS-Fuzz projects |
| model backend | a **Claude/ChatGPT subscription**, an API key or a local model | metered API keys |
| runtime | Docker | `uv` provisions Python **3.13** |
| where | [`v3-agentic-research/`](v3-agentic-research) | this directory |

Start with [FBv3](#quick-start--fbv3) for the current workflow or see the [FBv2 prerequisites](#prerequisites-fbv2) for the earlier system.

## Quick start — FBv3

You need Git, Docker with Compose v2, and a model.

```sh
git clone --depth 1 --filter=blob:none --sparse https://github.com/fuzzingbrain/afc-crs-all-you-need-is-a-fuzzing-brain.git fbv3
git -C fbv3 sparse-checkout set v3-agentic-research examples
cd fbv3/v3-agentic-research
./fbv3.sh setup
./fbv3.sh login claude
./fbv3.sh doctor --backend claude --smoke
./fbv3.sh scan https://github.com/zserge/jsmn.git --language c \
    --backend claude --time-limit 20m -o runs/first-scan
./fbv3.sh open runs/first-scan
```

On Windows, use `.\fbv3.ps1` in PowerShell with the same arguments, each command
on one line. For Codex, an API key or a local model, see
[Supported Models](https://fuzzingbrain.github.io/docs/supported_models/models.html).

### Examples

[`examples/target_projects/`](examples/target_projects/) has a ready start script for each of 28
open-source projects, such as curl, OpenSSL, FFmpeg and libxml2, with the settings
we used. Each script says at the top what it needs. For example, with a Claude API key:

```sh
export FBV3_API_KEY="your key"
../examples/target_projects/cjson/scan-cjson.sh --cost-limit 20 --time-limit 1h
```

Arguments you add are used instead of the ones in the script. Without them, this
script runs for up to six hours and may cost up to 100 US dollars.

**Everything else is in the [FBv3 Documentation](https://fuzzingbrain.github.io/docs/)**: how it works, the
scan modes, the results and all arguments.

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
