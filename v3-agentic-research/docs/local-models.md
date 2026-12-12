# Connect an existing model service

FBv3 connects to a model service that you already operate. You provide its API
URL and loaded model ID; FBv3 handles agent conversations and tool calls. Model
weights, inference engines, GPU allocation, and service lifecycle stay under
your control. FBv3 does not download weights or start a model server.

Select `--backend local` to run every role through that service. This mode does
not need a Claude Code or Codex login and does not fall back to a subscription
backend. The build, fuzzing, reproduction, and report checks stay the same.
See [model quality](model-quality.md) for the real-case comparison and release
criteria. No local model is currently advertised as having reached 90% parity.

## Service requirements

Use an existing Chat Completions endpoint that provides:

- `GET /v1/models` with the loaded model IDs.
- Streaming `POST /v1/chat/completions` with parsed function calls.
- A configured chat template and tool parser suitable for the selected model.
- Enough context for the task's input, tool results, and output budget.

For example, a local service on port 8080 can be inspected with:

```sh
curl --fail --silent --show-error --noproxy '*' http://127.0.0.1:8080/v1/models
```

On Windows, use `curl.exe` for this command. The current local backend accepts
localhost, loopback IPs, and `host.docker.internal`. If your authorized service
runs on another machine, configure its local forwarding separately and give
FBv3 that local URL. An unavailable model produces a preflight error; FBv3 will
not fetch or replace it.

## Connect FBv3

With a native FBv3 installation and the service already running:

```sh
fbv3 doctor --backend local --local-url http://127.0.0.1:8080/v1
fbv3 scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --backend local --local-url http://127.0.0.1:8080/v1 --profile small --budget 20 --duration 600 -o runs/local-first-scan
```

When the server advertises several models, add `--local-model ID` using an ID
from `/v1/models`. You can also set `FBV3_LOCAL_URL` and `FBV3_LOCAL_MODEL` in
your environment.

For a service requiring Bearer authentication, set `FBV3_LOCAL_API_KEY` in the
same shell before running FBv3. It is passed only to the local HTTP worker;
saved tasks, reports, CLI agents, and build/fuzzing tools do not receive it.

The Docker toolbox reaches a host service through `host.docker.internal`.
Configure your existing inference server to listen on an interface reachable
from Docker. On Linux with Docker Engine, inspect the host gateway with:

```sh
docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}'
```

Choose that address in your inference server's own configuration when needed.
On Docker Desktop for Windows/macOS, use the host interface supported by your
existing server and Docker Desktop. Then set up FBv3 and connect:

```sh
./fbv3.sh setup
./fbv3.sh doctor --backend local --local-url http://host.docker.internal:8080/v1
./fbv3.sh scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --backend local --local-url http://host.docker.internal:8080/v1 --profile small --budget 20 --duration 600 -o runs/local-first-scan
```

Windows uses the same commands with `.\fbv3.ps1`. `setup` prepares the FBv3
application and build/fuzzing toolchain; it does not install an inference engine
or model weights.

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
decoder as agent sessions. A malformed stochastic reply gets one fresh exchange
within the original preflight deadline; the complete round trip must still pass.
An incompatible model or chat template produces an actionable failure.
For a quality-focused Qwen4 evaluation on a service already allocated 128K
context, use the model author's
[generation guidance](https://huggingface.co/Qwen/Qwen4-35B-A3B) rather than
assuming an inference server's defaults are suitable:

```sh
fbv3 scan ./my-library --backend local --budget 20 --set agents.local.context_tokens=131072 --set agents.local.reasoning_effort=high --set agents.local.max_output_tokens=8192 --set 'agents.local.sampling={"temperature":1.0,"top_p":0.95,"top_k":20,"min_p":0.0,"presence_penalty":0.0,"repeat_penalty":1.0}'
```

The sampling object is optional and its supported keys are checked before a
run. Use your selected model/server's documented parameters; `repeat_penalty`
is the llama.cpp spelling. A larger context can retain more source evidence,
but its allocation must be increased both on the server and in the FBv3 task.
The saved local session metadata records the server build and its generation
defaults so quality results can be traced to the actual inference setup.
Doctor reports both the server context and the task's configured context/output
limits. Terminal roles reserve their last few turns for the required submission
and its validation errors; unverified evidence still cannot pass the normal gates.
Saved summaries also report measured request throughput and first-token latency.
When the server supplies generation timings, its token rate is reported separately;
rates are calculated from total tokens and time for each model and endpoint.
They also count discarded history exchanges, output-budget reductions, truncated
reply repairs, and shortened tool results. Use these alongside completed analyses
when assessing a small context window; high token throughput alone is insufficient.
Long tool responses are saved in the agent's session directory. The model receives
an excerpt and a path it can read, so large compiler logs and upstream discussions
remain available without filling the next request.
Local crash triagers start from a content-addressed evidence index. It lists the
original input, fault, audit and replay status, policy/feedback IDs, and every
upstream candidate URL; separate hashed field files retain the full evidence.
Later retries preserve earlier indexes. The triager must read the complete
rules, feedback and relevant upstream material before submitting its verdict.
The [real Commons Compress prompt control](data/local-triage-context-20261212.json)
preserves a failed 16K session and uses the same server tokenizer and tool schemas:
its initial input falls from 14,149 to 9,365 tokens, while every full evidence
field reconstructs exactly. This measures context capacity, not reportability.
Finding exports retain the complete indexed JSON, each field file, and their
hash receipt. If a triager later omits an already matched production reproduction
ID, `submit_triage` identifies the saved IDs and requests a corrected submission.
The [actual Commons Compress submission replay](data/triage-reproduction-id-20261212.json)
checks that the omission is caught within the session and the explicit ID is accepted.
When an upstream advisory refresh fails, a matching intact cached response is
revalidated against the current package and repository. Its candidates remain
available, with the original response hash, fetch time and refresh error;
the failed refresh still blocks a completed upstream lookup. The
[real Commons Compress rate-limit control](data/upstream-advisory-refresh-20261212.json)
retains five prior advisories instead of dropping them, without modifying the cache.
The subsequent [real 16K Commons Compress operation](data/local-16k-triage-result-20261212.json)
completed its 73-turn triager, standalone reproduction, independent production
review and security-impact review. Its final state is `needs_review` because
GitHub's advisory lookup was rate-limited; the 755-entry exported report verifies
intact. This is a historical known-defect control, not a new-discovery result.
Independent production and security reviewers can also cite their exact,
hash-bound replay evidence file. The report retains that file, and offline
verification checks its hash; a positive review still needs citations into both
the original source and reproducer. Replaying the
[actual rejected security-review submission](data/review-evidence-citations-20261212.json)
now accepts its valid replay-log citation without changing the submitted arguments
or any original evidence.
If an interrupted retriage hid an older successful reproduction, the next
triager can recover its independently reviewed bundle through at most 32 finding
revisions. The input, source archive, complete bundle hash, and original review
must match; the new session still verifies the production application again.
The [retained Commons Compress history](data/triage-reviewed-history-20261212.json)
checks this against the actual earlier reviewed bundle.
The field manifest now holds repeated paths, sizes and hashes; the starting
index retains its hash, field directory and names. Security advisories also keep
a bounded description excerpt, because a generic title cannot support a negative
root-cause comparison. The [second real 16K control](data/local-triage-context-v2-20261212.json)
records the first index's 78-turn incomplete reproduction and reduces its exact
initial request from 11,074 to 8,196 tokens, with the complete evidence unchanged.
When the service explicitly rejects an oversized conversation, FBv3 removes
complete old tool exchanges and retries within the same deadline. It preserves
the original task and latest exchange, and never re-executes an earlier tool.
Roles that must submit an artifact receive at most two follow-up turns if the
model stops without an accepted submission. These turns retain the original
permissions and deadline. A missing submission after those attempts is recorded
as a session error, so a text-only answer cannot count as completed analysis.
The triager's final submission turns retain `exec` and `verify_reproducer` for
finishing the production package; neither tool counts as a completed triage.
The live page and terminal retain the current role, model activity, remaining
time, tool execution, and report paths.

## Qwen, Kimi, and MiniMax

These adapters target local or self-hosted Chat Completions servers. The server
must expose `/v1/models`, streaming `/v1/chat/completions`, and parsed OpenAI-style
function calls. Your inference server remains responsible for loading the model,
applying its chat template, and parsing tool calls. Select the model already
advertised by that service; changing the FBv3 family setting only changes the
request adapter.

| Loaded model | Automatic request behavior | Serving reference |
| --- | --- | --- |
| Qwen family | Qwen thinking controls and preserved reasoning history | [Qwen4 model card](https://huggingface.co/Qwen/Qwen4-35B-A3B) |
| Kimi K2 series | Kimi thinking switch and preserved reasoning history | [K2.6 serving recipe](https://recipes.vllm.ai/moonshotai/Kimi-K2.6) |
| Kimi K3 series | Top-level effort plus the K3 template effort | [K3.1 Pro serving recipe](https://recipes.vllm.ai/moonshotai/Kimi-K3.1-Pro) |
| MiniMax M2 series | Server's native thinking behavior | [M2.5 deployment guide](https://github.com/MiniMax-AI/MiniMax-M2.5/blob/main/docs/vllm_deploy_guide.md) |
| MiniMax M3 | Template thinking mode | [M3 serving recipe](https://recipes.vllm.ai/MiniMaxAI/MiniMax-M3) |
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
`kimi-k3`, `minimax-m3`, `minimax`, or `openai`; the saved equivalent is
`agents.local.reasoning_format`. `none` leaves reasoning control to the server,
while `openai` sends only the top-level effort. Server-specific template settings
can be supplied with `--set 'agents.local.chat_template_kwargs={"preserve_thinking":true}'`.
These settings cannot replace the role's messages, tools, or permissions.

`reasoning_effort` accepts `off`, `low`, `medium`, `high`, `xhigh`, and `max`, or
an empty string to retain server defaults. The adapter maps `medium` to `high`
and `max` to `xhigh` for Qwen; Kimi K3 maps `medium` to `high` and `xhigh` to
`max`. Thinking-only Kimi K3 and MiniMax M3.1/M4 reject `off`. MiniMax M2 uses
the model's native thinking mode. M3 maps `off` to `disabled` and other efforts
to `enabled`; set its template `thinking_mode` to `adaptive` when desired.
Explicit template values override the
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
For an existing 128K service, add `--set agents.local.context_tokens=131072`;
otherwise these commands retain the configured context budget (16K by default).
