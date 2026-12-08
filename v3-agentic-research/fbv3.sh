#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
workspace="${FBV3_WORKSPACE:-$PWD}"
instance="${FBV3_INSTANCE:-fbv3}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --workspace) workspace="${2:?--workspace needs a directory}"; shift 2 ;;
        --instance) instance="${2:?--instance needs a name}"; shift 2 ;;
        *) break ;;
    esac
done
action="${1:---help}"
if [[ "$action" == --help || "$action" == -h || "$action" == help ]]; then
    cat <<'HELP'
FBv3 portable toolbox
Usage: fbv3.sh [--workspace DIR] [--instance NAME] COMMAND [ARGS...]

Start here: setup; login codex (or login claude); doctor; scan SOURCE --budget 20
Reports: dashboard, view RUN, findings REPORT, triage RUN, export RUN, unpack ARCHIVE, verify-report REPORT, reproduce REPORT, sarif RUN
Continue: resume RUN, compare OLD NEW, cancel RUN, recover RUN, collect-crashes RUN, minimize REPORT, verify-fix REPORT, feedback RUN FINDING, sync-feedback RUN, policy --help
Toolbox: start, stop, down, status, logs, shell, engine, import-login

Run COMMAND --help for its complete options. Windows uses fbv3.ps1 with the
same arguments. See docs/portable.md for installation and workspace examples.
HELP
    exit 0
fi
if [[ ! "$instance" =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
    echo "--instance must contain lowercase letters, digits, underscores or hyphens" >&2; exit 2
fi
if [[ ! -d "$workspace" ]]; then echo "workspace is not a directory: $workspace" >&2; exit 2; fi
export FBV3_WORKSPACE="$(cd -- "$workspace" && pwd)"
export FBV3_UID="${FBV3_UID:-$(id -u)}" FBV3_GID="${FBV3_GID:-$(id -g)}"
[[ "$FBV3_UID" != 0 ]] || export FBV3_UID=10001
[[ "$FBV3_GID" != 0 ]] || export FBV3_GID=10001
export FBV3_IMAGE="${FBV3_IMAGE:-fbv3-toolbox:local}"
command -v docker >/dev/null || { echo "Install Docker Desktop or Docker Engine first." >&2; exit 2; }
docker compose version >/dev/null || { echo "Docker Compose v2 is required." >&2; exit 2; }
engine_os="$(docker info --format '{{.OSType}}')" || { echo "Start Docker Engine or Docker Desktop first." >&2; exit 2; }
[[ "$engine_os" == linux ]] || { echo "FBv3 requires Linux containers. Switch Docker Desktop to Linux-container mode." >&2; exit 2; }
compose=(docker compose --project-name "$instance" --file "$script_dir/compose.yaml")
case "$action" in
    stop) exec "${compose[@]}" stop ;;
    down) exec "${compose[@]}" down ;;
    status) exec "${compose[@]}" ps ;;
    logs) shift; exec "${compose[@]}" logs "$@" ;;
esac
existing="$("${compose[@]}" ps -aq toolbox)"
if [[ -n "$existing" ]]; then
    mounted="$(docker inspect --format '{{index .Config.Labels "org.fuzzingbrain.workspace"}}' "$existing")"
    if [[ "$mounted" != "$FBV3_WORKSPACE" ]]; then
        echo "Instance $instance belongs to $mounted. Use --workspace '$mounted' or a different --instance." >&2
        exit 2
    fi
    if [[ "$action" == setup && "$(docker inspect --format '{{.State.Running}}' "$existing")" == true ]]; then
        active="$(docker exec "$existing" docker ps -q --filter label=fbv3.run)"
        if [[ -n "$active" ]]; then
            echo "Instance $instance has active FBv3 jobs. Wait for them to finish before setup." >&2
            exit 2
        fi
        active="$(docker exec --user fbv3 "$existing" fbv3-container active-jobs 2>/dev/null || true)"
        if [[ -n "$active" ]]; then
            echo "Instance $instance has active FBv3 jobs: $active. Wait for them to finish before setup." >&2
            exit 2
        fi
    fi
fi
if [[ "$action" == setup ]] || ! docker image inspect "$FBV3_IMAGE" >/dev/null 2>&1; then
    "${compose[@]}" build
fi
recreate=(--no-recreate)
if [[ "$action" == setup ]]; then recreate=(); fi
"${compose[@]}" up --detach --wait --wait-timeout 180 --no-build ${recreate[@]+"${recreate[@]}"}
if [[ "$action" == start ]]; then exit 0; fi
if [[ "$action" == import-login ]]; then
    if [[ $# != 2 && ! ( $# == 4 && "${3:-}" == --from ) ]]; then
        echo "usage: import-login claude|codex [--from FILE]" >&2; exit 2
    fi
    case "${2:-}" in
        codex) credential="${CODEX_HOME:-$HOME/.codex}/auth.json" ;;
        claude) credential="${CLAUDE_CONFIG_DIR:-$HOME/.claude}/.credentials.json" ;;
        *) echo "usage: import-login claude|codex [--from FILE]" >&2; exit 2 ;;
    esac
    if [[ $# == 4 ]]; then credential="$4"; fi
    [[ -f "$credential" ]] || { echo "No file-based login found; use login ${2}." >&2; exit 2; }
    exec "${compose[@]}" exec -T --user fbv3 --workdir /workspace toolbox fbv3-container import-login "$2" < "$credential"
fi
tty=()
if [[ ! -t 0 || ! -t 1 ]]; then tty=(-T); fi
policy_env=()
case "$action" in
    scan|run|check|triage|feedback|sync-feedback|policy|resume)
        [[ -z "${GH_TOKEN:-}" ]] || policy_env+=(--env GH_TOKEN)
        [[ -z "${GITHUB_TOKEN:-}" ]] || policy_env+=(--env GITHUB_TOKEN)
        ;;
esac
exec "${compose[@]}" exec ${tty[@]+"${tty[@]}"} ${policy_env[@]+"${policy_env[@]}"} --user fbv3 --workdir /workspace toolbox fbv3-container "$@"
