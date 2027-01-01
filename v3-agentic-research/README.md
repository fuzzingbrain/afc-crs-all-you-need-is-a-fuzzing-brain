# FBv3

FBv3 takes the source of a C, C++ or Java project, writes its own fuzz harnesses,
runs them, and hands you bug reports that were reproduced outside the fuzzer.

**[Read the documentation](https://fuzzingbrain.github.io/docs/)**

## Quickstart

You need Git, Docker with Compose v2, and a model: a Claude or ChatGPT
subscription, an API key, or a model on your own computer.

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
[Supported Models](https://fuzzingbrain.github.io/docs/#supported-models).

FBv3 opens no issues and contacts no maintainers. Scan only projects you are
allowed to test.
