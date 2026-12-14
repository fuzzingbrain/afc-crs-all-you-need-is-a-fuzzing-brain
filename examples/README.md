<!-- SPDX-License-Identifier: Apache-2.0 -->
# FuzzingBrain examples

[FBv3](../v3-agentic-research/README.md) turns C/C++ or Java source into verified bug reports.
Bring your existing model service; FBv3 does not download or host models.

Start with the [worked C, Java, and report-delivery examples](fbv3/README.md).

## Supported models

| Backend | Models | Status |
| --- | --- | --- |
| `claude` | Your Claude Code subscription | Supported |
| `codex` | Your Codex subscription | Supported |
| `local` | Qwen, including Qwen4-35B-A3B Q4_K_M | Qwen4 end-to-end tested |
| `local` | Kimi K2 / K3 | Protocol tested; real-model acceptance pending |
| `local` | MiniMax M2 / M3 / M4 | Protocol tested; real-model acceptance pending |
| `local` | Other streaming Chat Completions servers | Run `doctor` first |

## Connect and scan

Install [FBv3](../v3-agentic-research/README.md) and Docker first. Set the URL and
model ID to values from your existing service's `/v1/models` endpoint.
The Qwen example assumes the service already has 128K context allocated.

```bash
export FBV3_LOCAL_URL=http://127.0.0.1:8080/v1
curl --fail --silent --show-error --noproxy '*' "$FBV3_LOCAL_URL/models"
export FBV3_LOCAL_MODEL=qwen4-35b-a3b-q4_k_m

fbv3 doctor --backend local
fbv3 scan https://github.com/zserge/jsmn.git \
  --revision 25647e692c7906b96ffd2b05ca54c097948e879c \
  --backend local --profile small --sessions 1 --budget 20 --duration 600 \
  --set agents.local.context_tokens=131072 \
  --set agents.local.reasoning_effort=high \
  --set agents.local.max_output_tokens=8192 -o runs/jsmn-local
fbv3 summary runs/jsmn-local
fbv3 open runs/jsmn-local
fbv3 export runs/jsmn-local -o runs/jsmn-local.tar.gz
fbv3 verify-bundle runs/jsmn-local.tar.gz
```

For Kimi or MiniMax, change the URL and model ID; the workflow stays the same.
For example: `moonshotai/Kimi-K2.6` or `MiniMaxAI/MiniMax-M2.5`.
Custom aliases can use `--local-family qwen|kimi|minimax`.
If the service requires Bearer authentication, set `FBV3_LOCAL_API_KEY`.
See [connection settings](../v3-agentic-research/docs/local-models.md) for
reasoning options, local forwarding, and Docker/PowerShell usage.

With a logged-in subscription CLI:

```bash
fbv3 scan ./my-library --backend codex --budget 20 -o runs/my-library
# Use --backend claude to select Claude Code.
```

## Java/JVM

```bash
fbv3 setup --language jvm
fbv3 doctor --language jvm --smoke --backend local
fbv3 scan ./my-java-project --language jvm --backend local \
  --allow-build-network --budget 45 --duration 900 -o runs/java-local
```

The [Jazzer workflow](../v3-agentic-research/docs/jvm.md) keeps source analysis,
harness review, coverage, production reproduction, and report verification.

## More examples

- [Pinned acceptance cases: jsmn → inih r62 → yyjson](../v3-agentic-research/docs/local-models.md#check-real-discovery-and-delivery)
- [Runtime context guidance](../v3-agentic-research/docs/context-guidance.md): add `--set directed.context_guidance=true`.
- [Automated acceptance tests](../v3-agentic-research/docs/testing.md)
- [Model quality criteria](../v3-agentic-research/docs/model-quality.md)
- FBv2: [task files](aixcc/) · [AIxCC challenge data](aixcc-challenges/README.md)
