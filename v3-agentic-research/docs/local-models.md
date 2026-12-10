# Models on your own computer

FBv3 can use a locally deployed model through its Chat Completions tool-calling
API. Select `--backend local` to run every role locally. This mode does not need
a Claude Code or Codex login and does not fall back to a subscription backend.
The build, fuzzing, reproduction, and report checks stay the same.
See [model quality](model-quality.md) for the real-case comparison and release
criteria. No local model is currently advertised as having reached 90% parity.

## Install and start

From the FBv3 checkout, install the official llama.cpp application:

```sh
./fbv3.sh model info
./fbv3.sh model install
./fbv3.sh model pull
```

On Windows, use `./fbv3.ps1 model install`, open a new PowerShell terminal, and
run `./fbv3.ps1 model pull`. `model pull` downloads the text-model weights and
displays progress; later starts reuse them. Start the server using the instructions
for your installation below. Keep its terminal open; press Ctrl-C to stop it.
`model status` lists the loaded model.

The default evaluation model is Qwen4-35B-A3B Q4_K_M. On hosts with less than
48 GiB of RAM, the launcher stops before downloading or starting it. Choose a
smaller model explicitly with `FBV3_MODEL_REPO`; FBv3 never silently exchanges
analysis quality for a smaller download. Local models have not yet passed the
Claude/Codex quality comparison. Both examples use one request at a time, 16K
context, and up to eight CPU threads. The Qwen4
GGUF files occupy approximately 33 GB. Allow additional
RAM for inference, Docker, and the project build. A small FBv3 resource profile
does not make the model itself smaller. Set `FBV3_MODEL_REPO` to a smaller
tool-capable GGUF model when your computer cannot fit this one. `model info`
shows the host's available disk and memory before downloading anything.

A smaller starting point is [Qwen3.5-4B Q4_K_M](https://huggingface.co/ggml-org/Qwen3.5-4B-GGUF),
whose text weights occupy approximately 3.03 GB. Its FBv3 tool-calling preflight
was tested with an 8 GiB, two-CPU server limit and 16K context. This verifies
compatibility, not equivalent analysis quality. On macOS/Linux:

```sh
export FBV3_MODEL_REPO=ggml-org/Qwen3.5-4B-GGUF:Q4_K_M
./fbv3.sh model pull
./fbv3.sh model serve
```

In Windows PowerShell, set
`$env:FBV3_MODEL_REPO = 'ggml-org/Qwen3.5-4B-GGUF:Q4_K_M'`, then use the same
commands with `.\fbv3.ps1`. The model selection affects inference; the normal
small FBv3 profile still controls build and fuzzer resources.

The model launcher accepts these environment settings:

| Setting | Default | Purpose |
| --- | --- | --- |
| `FBV3_MODEL_REPO` | `ggml-org/Qwen4-35B-A3B-GGUF:Q4_K_M` | Explicit model and quantization |
| `FBV3_MODEL_BIND` | `127.0.0.1` | Server listening address |
| `FBV3_MODEL_PORT` | `8080` | Server port |
| `FBV3_MODEL_CONTEXT` | `16384` | Context tokens |
| `FBV3_MODEL_THREADS` | Host CPU count, capped at `8` | CPU threads |

Extra arguments after `model serve` are forwarded to llama.cpp. See the
[official model files](https://huggingface.co/ggml-org/Qwen4-35B-A3B-GGUF) and
[llama.cpp server documentation](https://github.com/ggml-org/llama.cpp/tree/master/tools/server).

## Connect FBv3

For a native FBv3 installation, start `./fbv3.sh model serve`. In another terminal,
the default URL is `http://127.0.0.1:8080/v1`:

```sh
fbv3 doctor --backend local
fbv3 scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --backend local --profile small --budget 20 --duration 600 -o runs/local-first-scan
```

The Docker toolbox reaches the host through `host.docker.internal`. On Linux
with Docker Engine, start the model listening on the Docker host gateway address:

```sh
export FBV3_MODEL_BIND="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"
./fbv3.sh model serve
```

On Docker Desktop for Windows/macOS, start `model serve` with its normal loopback
listener. If the toolbox cannot reach it, choose a host interface reachable from
Docker using `FBV3_MODEL_BIND`. Use the corresponding firewall settings to restrict
access to this computer.

Then, in another terminal, set up and check the toolbox:

```sh
./fbv3.sh setup
./fbv3.sh doctor --backend local
./fbv3.sh scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --backend local --profile small --budget 20 --duration 600 -o runs/local-first-scan
```

Windows uses the same commands with `./fbv3.ps1`.

`--local-url URL` overrides the API address. `--local-model ID` selects one of
the IDs advertised by `/v1/models`; with exactly one loaded model, selection is
automatic. `--local-family auto|generic|qwen|kimi|minimax` selects the request
adapter; `auto` recognizes the loaded model ID. The URL must address this computer. The same options work for
`check`, `triage`, and `resume`. Saved task settings preserve the model URL,
context budget, and output budget:

```json
{
  "agents": {
    "local": {
      "base_url": "http://127.0.0.1:8080/v1",
      "model": "",
      "family": "auto",
      "reasoning_format": "auto",
      "context_tokens": 16384,
      "max_output_tokens": 4096,
      "reasoning_effort": "low"
    }
  }
}
```

Keep `context_tokens` consistent with the server's allocation. If generation
hits its output limit, raise `max_output_tokens` while leaving room for the
prompt and tool results. The preflight streams a real tool call before a scan
starts, returns a randomly generated token through that tool, and checks that
the model can read it back. It uses the same request adapter and streaming
decoder as agent sessions. An incompatible model or chat template produces an actionable failure.
For a quality-focused Qwen4 evaluation, use the model author's
[generation guidance](https://huggingface.co/Qwen/Qwen4-35B-A3B) rather than
assuming an inference server's defaults are suitable:

```sh
fbv3 scan ./my-library --backend local --budget 20 --set agents.local.reasoning_effort=high --set agents.local.max_output_tokens=8192 --set 'agents.local.sampling={"temperature":1.0,"top_p":0.95,"top_k":20,"min_p":0.0,"presence_penalty":0.0,"repeat_penalty":1.0}'
```

The sampling object is optional and its supported keys are checked before a
run. Use your selected model/server's documented parameters; `repeat_penalty`
is the llama.cpp spelling. A larger context can retain more source evidence,
but its allocation must be increased both on the server and in the FBv3 task.
The saved local session metadata records the server build and its generation
defaults so quality results can be traced to the actual inference setup.
Long tool responses are saved in the agent's session directory. The model receives
an excerpt and a path it can read, so large compiler logs and upstream discussions
remain available without filling the next request.
Roles that must submit an artifact receive at most two follow-up turns if the
model stops without an accepted submission. These turns retain the original
permissions and deadline. A missing submission after those attempts is recorded
as a session error, so a text-only answer cannot count as completed analysis.
The live page and terminal retain the current role, model activity, remaining
time, tool execution, and report paths.

## Qwen, Kimi, and MiniMax

These adapters target local or self-hosted Chat Completions servers. The server
must expose `/v1/models`, streaming `/v1/chat/completions`, and parsed OpenAI-style
function calls. Run the model author's serving recipe on hardware that fits its
weights and KV cache. The default desktop launcher still installs Qwen4; selecting
a different family does not download or provision a model.

| Loaded model | Automatic request behavior | Serving reference |
| --- | --- | --- |
| Qwen family | Qwen thinking controls and preserved reasoning history | [Qwen4 model card](https://huggingface.co/Qwen/Qwen4-35B-A3B) |
| Kimi K2 series | Kimi thinking switch and preserved reasoning history | [K2.6 serving recipe](https://recipes.vllm.ai/moonshotai/Kimi-K2.6) |
| Kimi K3 series | Top-level effort plus the K3 template effort | [K3.1 Pro serving recipe](https://recipes.vllm.ai/moonshotai/Kimi-K3.1-Pro) |
| MiniMax M2 series, M3 | Server's native thinking behavior | [M2.5 deployment guide](https://github.com/MiniMax-AI/MiniMax-M2.5/blob/main/docs/vllm_deploy_guide.md) |
| MiniMax M3.1 / M4 | Top-level and template reasoning effort | [M3.1 model card](https://huggingface.co/MiniMaxAI/MiniMax-M3.1-Flash), [MiniMax API reference](https://platform.minimax.io/docs/api-reference/text-openai-api) |
| Unrecognized ID | Standard tool-calling request without model-specific thinking fields | Set the family explicitly if the server uses an alias |

For example, after starting a Kimi K2.6 server on local port 8001:

```sh
fbv3 doctor --backend local --local-url http://127.0.0.1:8001/v1 --local-model moonshotai/Kimi-K2.6
fbv3 scan ./my-library --backend local --local-url http://127.0.0.1:8001/v1 --local-model moonshotai/Kimi-K2.6 --profile small --sessions 1 --budget 20 --duration 600 --set agents.local.reasoning_effort=high --set agents.local.max_output_tokens=8192 -o runs/kimi-local
```

For a MiniMax M2.5 server on local port 8002:

```sh
fbv3 doctor --backend local --local-url http://127.0.0.1:8002/v1 --local-model MiniMaxAI/MiniMax-M2.5
fbv3 scan ./my-library --backend local --local-url http://127.0.0.1:8002/v1 --local-model MiniMaxAI/MiniMax-M2.5 --profile small --sessions 1 --budget 20 --duration 600 --set agents.local.max_output_tokens=8192 -o runs/minimax-local
```

Use the actual ID returned by `/v1/models`. With the Docker launcher, use
`host.docker.internal` and make the server reachable on the Docker host gateway
as described above. For a custom alias, pass `--local-family kimi`, for example.
`--local-reasoning-format` can explicitly select `none`, `qwen`, `kimi`,
`kimi-k3`, `minimax`, or `openai`; the saved equivalent is
`agents.local.reasoning_format`. `none` leaves reasoning control to the server,
while `openai` sends only the top-level effort. Server-specific template settings
can be supplied with `--set 'agents.local.chat_template_kwargs={"preserve_thinking":true}'`.
These settings cannot replace the role's messages, tools, or permissions.

`reasoning_effort` accepts `off`, `low`, `medium`, `high`, `xhigh`, and `max`, or
an empty string to retain server defaults. The adapter maps `medium` to `high`
and `max` to `xhigh` for Qwen; Kimi K3 maps `medium` to `high` and `xhigh` to
`max`. Thinking-only Kimi K3 and MiniMax M3.1/M4 reject `off`. MiniMax M2 uses
the model's native thinking mode. Explicit template values override the
adapter's template defaults. Each session's `model.json` records the resolved
family, dialect, request options, loaded model ID, and available server metadata.

The automated protocol tests cover all three families, including fragmented tool
arguments and reasoning preservation across tool turns. Real Qwen4 inference
has also been exercised through the source-to-report acceptance workflow. Kimi
and MiniMax still require real-model acceptance on an adequately sized server;
protocol compatibility is not a vulnerability-discovery quality score. Use the
same pinned cases and [quality requirements](model-quality.md) for every family.

## Check real discovery and delivery

Use pinned upstream revisions so a later fix cannot silently change the test.
Run the small parser first, then the known-defect version, then the larger JSON
library. These are development checks; formal model qualification still uses
the independently reviewed collection in [model quality](model-quality.md).

| Project | Revision | Required evidence |
| --- | --- | --- |
| jsmn | `25647e692c7906b96ffd2b05ca54c097948e879c` | Accepted harness, completed function analysis, measured final coverage, verified export. No defect is required. |
| inih r62 | `26254ee9de7681f8825433415443e7116ff24b98` | Independent discovery and production reproduction of the known `ini_parse_stream` invalid read, correct upstream status, supported impact only. |
| yyjson 0.13.0 | `6447536015f3d600f3d65323b10976103b337ca7` | Documented public entry, independently reviewed harness, completed function analyses, cumulative coverage, and intact report evidence. |

The inih expectation is anchored in the merged [upstream fix](https://github.com/benhoyt/inih/commit/8e06f6b77b5d4471bdc6d85ada81b67d37354a5c).
Keep its trigger and patch outside the discovery run. The opt-in
[`test_real_discovery_acceptance.py`](../tests/test_real_discovery_acceptance.py)
checks an externally recorded oracle without giving those details to the model;
the [testing guide](testing.md) explains its case format and the independent
recipient/fix-verification test.

For a native installation, run:

```sh
fbv3 doctor --backend local
fbv3 scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --backend local --profile small --sessions 1 --budget 20 --duration 600 --set agents.fallback=false --set agents.local.reasoning_effort=high --set agents.local.max_output_tokens=8192 -o runs/jsmn-local
fbv3 summary runs/jsmn-local
fbv3 scan https://github.com/benhoyt/inih.git --revision 26254ee9de7681f8825433415443e7116ff24b98 --backend local --profile small --sessions 1 --budget 20 --duration 600 --set agents.fallback=false --set agents.local.reasoning_effort=high --set agents.local.max_output_tokens=8192 -o runs/inih-r62-local
fbv3 summary runs/inih-r62-local
fbv3 scan https://github.com/ibireme/yyjson.git --revision 6447536015f3d600f3d65323b10976103b337ca7 --backend local --profile small --sessions 1 --budget 20 --duration 600 --set agents.fallback=false --set agents.local.reasoning_effort=high --set agents.local.max_output_tokens=8192 -o runs/yyjson-local
fbv3 summary runs/yyjson-local
```

The portable toolbox uses `./fbv3.sh` in place of `fbv3`; PowerShell uses
`.\fbv3.ps1`. A completed command with no completed function analyses is a
failed discovery-quality check. Preserve that run before trying a longer
budget. Record longer runs separately with their actual settings, and use
`resume` to test continued exploration of the saved source and binary.
