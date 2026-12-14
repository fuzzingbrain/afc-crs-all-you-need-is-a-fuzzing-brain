# Run FBv3 on C and Java projects

Run these commands from `v3-agentic-research/` after [toolbox setup and login](../../v3-agentic-research/README.md#start-here). The examples use Codex. With a Claude Code login, change `--backend codex` to `--backend claude`. With a native installation, replace `./fbv3.sh` with `fbv3`. PowerShell users can use `.\fbv3.ps1` in its place. Choose fresh output names when repeating a run.

## 1. Inspect a C scan before launching it

Print the resolved task for jsmn's JSON parser. Check the source revision, target and time limit in the JSON.

```sh
./fbv3.sh scan https://github.com/zserge/jsmn.git --revision 25647e692c7906b96ffd2b05ca54c097948e879c --function jsmn_parse --backend codex --sessions 1 --budget 20 --duration 600 -o runs/jsmn-example --dry-run
```

Remove `--dry-run` to start the scan. While it runs, use `./fbv3.sh watch runs/jsmn-example --live` from another terminal.

## 2. Scan a Maven project with Jazzer

This revision of OWASP JSON Sanitizer has a [retained JVM acceptance record](../../v3-agentic-research/docs/data/jvm-jdk-matrix-20261212.json). The build needs network access for dependencies. The scan has a 20-minute budget, including build and review.

```sh
./fbv3.sh setup --language jvm
./fbv3.sh doctor --language jvm --no-agent --smoke
./fbv3.sh scan https://github.com/OWASP/json-sanitizer.git --revision 3c41873bb623d04f103c4c689c4efd44fa1eb03f --language jvm --allow-build-network --backend codex --sessions 1 --budget 20 --duration 600 -o runs/java-example
./fbv3.sh summary runs/java-example
```

Use `./fbv3.sh resources` to see the selected limits. In a retained Netty run, initial coverage exceeded the small profile’s 512 MiB RSS limit. For a larger target on a host with enough memory, put `--profile standard` before `scan`.

Read the run status and measured coverage in the summary. A scan can finish with zero reportable findings.

## 3. Deliver a saved run for offline inspection

Use the output directory from example 2, or substitute another completed run. Choose an archive name that does not exist yet.

```sh
./fbv3.sh findings runs/java-example
./fbv3.sh export runs/java-example -o runs/java-example.tar.gz
./fbv3.sh verify-bundle runs/java-example.tar.gz
```

The recipient can run the last command on their copy of the archive. It checks the files against the bundle manifest. The finding's report records the separate production-replay and security-review decisions.
