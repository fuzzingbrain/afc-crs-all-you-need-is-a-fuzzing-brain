<!-- SPDX-License-Identifier: Apache-2.0 -->
# FuzzingBrain examples

Use [FBv3](../v3-agentic-research/README.md) to scan a C/C++ repository, build
and review its fuzz harness, explore the reachable code, and produce independently
verified reports. The older FBv2 examples remain in [`aixcc/`](aixcc/) and
[`aixcc-challenges/`](aixcc-challenges/README.md).

## Supported model backends

| Backend | Models and connection | Validation status |
| --- | --- | --- |
| `claude` | Claude models available through your logged-in Claude Code subscription | Existing FBv3 production workflow |
| `codex` | Models available through your logged-in Codex subscription | Existing FBv3 production workflow |
| `local` — Qwen | Locally served Qwen models, including `ggml-org/Qwen4-35B-A3B-GGUF:Q4_K_M` | Real Qwen4 source-to-report acceptance passed |
| `local` — Kimi | Self-hosted Kimi K2 and K3 series, including K2.6 and K3.1 Pro | Protocol tests passed; real-model acceptance requires a suitable server |
| `local` — MiniMax | Self-hosted MiniMax M2, M3, and M4 series | Protocol tests passed; real-model acceptance requires a suitable server |
| `local` — generic | Other local Chat Completions servers with streaming function calls | Run `doctor` and the real acceptance cases before relying on results |

The local backend keeps every role on the selected local server. It does not
require a Claude or Codex login. The server must expose `/v1/models` and
streaming `/v1/chat/completions` with parsed function calls. FBv3 checks a complete
tool-call round trip before scanning. See [model compatibility and serving
references](../v3-agentic-research/docs/local-models.md#qwen-kimi-and-minimax)
for generation-specific settings and deployment requirements.

Protocol compatibility does not establish equal vulnerability-discovery quality.
Use the same [model quality criteria](../v3-agentic-research/docs/model-quality.md)
for each model being evaluated.

## Install FBv3

From the repository root, with Python 3.11+ and Docker available:

```bash
cd v3-agentic-research
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

In PowerShell, create the environment with `py -3 -m venv .venv`, activate it
with `.\.venv\Scripts\Activate.ps1`, and run the same pip command. Keep the
environment active in each terminal used below. The [portable Docker
toolbox](../v3-agentic-research/docs/portable.md) is another installation option.

## Run with Qwen4

Check capacity, install the host inference runtime, and start the model:

```bash
./fbv3.sh model info
./fbv3.sh model install
./fbv3.sh model pull
./fbv3.sh model serve
```

PowerShell uses `.\fbv3.ps1` in place of `./fbv3.sh`. Keep the model server
running. The default model is Qwen4-35B-A3B Q4_K_M; its weights occupy about
33 GB, and inference also needs memory for context. See the [local model
guide](../v3-agentic-research/docs/local-models.md#install-and-start) for capacity
checks, smaller explicitly selected models, and Docker networking.

In another terminal, run the pinned jsmn example:

```bash
fbv3 doctor --backend local
fbv3 scan https://github.com/zserge/jsmn.git \
  --revision 25647e692c7906b96ffd2b05ca54c097948e879c \
  --backend local --local-family qwen --profile small --sessions 1 \
  --budget 20 --duration 600 \
  --set agents.local.reasoning_effort=high \
  --set agents.local.max_output_tokens=8192 \
  -o runs/jsmn-qwen
fbv3 summary runs/jsmn-qwen
fbv3 open runs/jsmn-qwen
fbv3 export runs/jsmn-qwen -o runs/jsmn-qwen.tar.gz
fbv3 verify-bundle runs/jsmn-qwen.tar.gz
```

The Bash backslashes above continue a command onto the next line. In PowerShell,
put each command on one line or use backticks for line continuation. Replace the
repository URL with your own source directory or HTTPS repository, and choose a
new output directory for each scan. A run with no confirmed vulnerabilities is
a valid result; inspect completed analyses and measured coverage as well.

## Connect a Kimi or MiniMax server

Start the selected model on hardware that can fit it, using the model author's
serving instructions linked from the [compatibility
guide](../v3-agentic-research/docs/local-models.md#qwen-kimi-and-minimax). The
following examples assume those services are already listening locally. Use the
exact model ID returned by each server's `/v1/models` endpoint.

```bash
# Kimi K2.6, served on local port 8001
fbv3 doctor --backend local --local-url http://127.0.0.1:8001/v1 --local-model moonshotai/Kimi-K2.6
fbv3 scan https://github.com/zserge/jsmn.git \
  --revision 25647e692c7906b96ffd2b05ca54c097948e879c \
  --backend local --local-url http://127.0.0.1:8001/v1 \
  --local-model moonshotai/Kimi-K2.6 --profile small --sessions 1 \
  --budget 20 --duration 600 --set agents.local.reasoning_effort=high \
  --set agents.local.max_output_tokens=8192 -o runs/jsmn-kimi

# MiniMax M2.5, served on local port 8002
fbv3 doctor --backend local --local-url http://127.0.0.1:8002/v1 --local-model MiniMaxAI/MiniMax-M2.5
fbv3 scan https://github.com/zserge/jsmn.git \
  --revision 25647e692c7906b96ffd2b05ca54c097948e879c \
  --backend local --local-url http://127.0.0.1:8002/v1 \
  --local-model MiniMaxAI/MiniMax-M2.5 --profile small --sessions 1 \
  --budget 20 --duration 600 --set agents.local.max_output_tokens=8192 \
  -o runs/jsmn-minimax
```

FBv3 detects the family from the loaded model ID. If the server uses a custom
alias, select `--local-family qwen`, `kimi`, or `minimax` explicitly. A custom
alias for Kimi K3 also needs `--local-reasoning-format kimi-k3`; use
`--local-reasoning-format minimax` for the newer MiniMax effort protocol. Set
`agents.local.context_tokens` to the server's actual context allocation when
changing it from the default. The output budget must remain below that limit.

With the portable toolbox, replace `fbv3` with `./fbv3.sh` or `.\fbv3.ps1` and
address the host model as `http://host.docker.internal:PORT/v1`. On Linux, bind
the inference server to the Docker host gateway as described in the
[connection guide](../v3-agentic-research/docs/local-models.md#connect-fbv3).

## Run with a subscription backend

Install and log into the CLI for the backend you want to use:

```bash
# Choose one backend.
npm install -g @openai/codex
codex login
fbv3 scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --backend codex --profile small --budget 20 --duration 600 -o runs/jsmn-codex

# Or use Claude Code.
npm install -g @anthropic-ai/claude-code
claude
fbv3 scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --backend claude --profile small --budget 20 --duration 600 -o runs/jsmn-claude
```

Complete Claude's login before running its scan. See the [FBv3 quick
start](../v3-agentic-research/README.md) for the equivalent portable setup.

## Evaluate the complete workflow

Run the pinned projects in this order: **jsmn → inih r62 → yyjson 0.13.0**.
jsmn checks the full workflow, inih checks discovery and handling of a known
upstream-fixed defect, and yyjson exercises more complex public API selection
and coverage. The [acceptance guide](../v3-agentic-research/docs/local-models.md#check-real-discovery-and-delivery)
contains their exact revisions and commands. The [automated real-model
test](../v3-agentic-research/docs/testing.md) also verifies the exported report
package and retains the complete evidence.
