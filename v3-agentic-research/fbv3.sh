#!/usr/bin/env bash
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
workspace="${FBV3_WORKSPACE:-$PWD}"
instance="${FBV3_INSTANCE:-fbv3}"
profile="${FBV3_RESOURCE_PROFILE:-auto}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --workspace) workspace="${2:?--workspace needs a directory}"; shift 2 ;;
        --instance) instance="${2:?--instance needs a name}"; shift 2 ;;
        --profile) profile="${2:?--profile needs auto, small, or standard}"; shift 2 ;;
        *) break ;;
    esac
done
action="${1:---help}"
if [[ "$action" == model ]]; then
    echo 'FBv3 connects to an existing model service. Use doctor --backend local --local-url URL --local-model ID.' >&2
    exit 2
fi
if [[ "$action" == --help || "$action" == -h || "$action" == help ]]; then
    cat <<'HELP'
FBv3 portable toolbox
Usage: fbv3.sh [--workspace DIR] [--instance NAME] [--profile auto|small|standard] COMMAND [ARGS...]

Start here: setup; login codex (or login claude); doctor; scan SOURCE --budget 20
Java/JVM: setup --language jvm; scan SOURCE --language jvm --budget 20
Existing model service: doctor --backend local --local-url URL --local-model ID
Reports: open RUN [--live], dashboard, summary RUN, view RUN, findings REPORT, triage RUN, export RUN, unpack ARCHIVE, verify-report REPORT, reproduce REPORT, sarif RUN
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
if [[ "$action" == open ]]; then
    if [[ $# -lt 2 || "${2:-}" == --help || "${2:-}" == -h ]]; then
        echo 'Usage: open RUN [--live|--report] [--print]'
        [[ $# -ge 2 ]] && exit 0 || exit 2
    fi
    page_root="$2"; shift 2
    page_mode=auto; page_print=false
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --live|--report) [[ "$page_mode" == auto ]] || { echo 'Choose either --live or --report.' >&2; exit 2; }; page_mode="${1#--}" ;;
            --print) page_print=true ;;
            *) echo "Unknown open option: $1" >&2; exit 2 ;;
        esac
        shift
    done
    [[ "$page_root" == /* ]] || page_root="$FBV3_WORKSPACE/$page_root"
    [[ -d "$page_root" ]] || { echo "Saved run directory not found: $page_root" >&2; exit 2; }
    page_root="$(cd -- "$page_root" && pwd)"
    page_names=(summary.html report.html live.html)
    [[ "$page_mode" != live ]] || page_names=(live.html)
    [[ "$page_mode" != report ]] || page_names=(report.html)
    page_path=""
    for page_name in "${page_names[@]}"; do
        if [[ -f "$page_root/$page_name" && ! -L "$page_root/$page_name" ]]; then page_path="$page_root/$page_name"; break; fi
    done
    [[ -n "$page_path" ]] || { echo "No requested HTML page is available in $page_root" >&2; exit 2; }
    if [[ "$page_print" == true ]]; then printf '%s\n' "$page_path"; exit 0; fi
    echo "Opening $page_path" >&2
    if [[ "$(uname -s)" == Darwin ]]; then exec open -- "$page_path"
    elif command -v wslview >/dev/null; then exec wslview "$page_path"
    elif command -v xdg-open >/dev/null; then exec xdg-open "$page_path"
    else echo "No desktop browser opener found. Open this file manually: $page_path" >&2; exit 2; fi
fi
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
case "$profile" in auto|small|standard) ;; *) echo "--profile must be auto, small, or standard" >&2; exit 2 ;; esac
read -r engine_bytes engine_cpus <<< "$(docker info --format '{{.MemTotal}} {{.NCPU}}')"
if [[ ! "$engine_bytes" =~ ^[0-9]+$ || ! "$engine_cpus" =~ ^[0-9]+$ || "$engine_cpus" -lt 1 ]]; then
    echo "Docker did not report valid memory and CPU capacity." >&2; exit 2
fi
engine_mb=$((engine_bytes / 1048576))
if (( engine_mb < 2048 )); then echo "FBv3 needs at least 2 GiB assigned to Docker; increase Docker's memory allocation." >&2; exit 2; fi
requested_profile="$profile"
if [[ "$profile" == auto ]]; then
    if (( engine_mb < 8192 || engine_cpus < 2 )); then profile=small; else profile=standard; fi
fi
reserve_mb=1024
if (( engine_mb < 4096 )); then reserve_mb=512; fi
available_mb=$((engine_mb - reserve_mb))
if [[ "$profile" == small ]]; then default_mb=3072; default_cpus=1; job_mb=1024; else default_mb=8192; default_cpus=2; job_mb=4096; fi
(( default_mb <= available_mb )) || default_mb=$available_mb
(( default_cpus <= engine_cpus )) || default_cpus=$engine_cpus
export FBV3_RESOURCE_PROFILE="$profile"
export FBV3_MEMORY="${FBV3_MEMORY:-${default_mb}m}" FBV3_CPUS="${FBV3_CPUS:-$default_cpus}"
# Resolve explicit Docker memory units before deriving nested-job defaults.
outer_mb="$(awk -v value="$FBV3_MEMORY" 'BEGIN {v=tolower(value); if(v !~ /^[0-9]+([.][0-9]+)?[bkmg]?$/) exit 1; unit=substr(v,length(v)); n=v+0; if(unit=="g") n*=1024; else if(unit=="k") n/=1024; else if(unit!="m") n/=1048576; printf "%.0f", int(n)}')" || { echo "Invalid FBV3_MEMORY." >&2; exit 2; }
(( outer_mb >= 512 )) || { echo "FBV3_MEMORY must be at least 512 MiB." >&2; exit 2; }
if [[ "$profile" == small ]]; then nested_mb=$((outer_mb / 3)); else nested_mb=$((outer_mb - 512)); fi
(( job_mb <= nested_mb )) || job_mb=$nested_mb
export FBV3_DOCKER_MEMORY_MB="${FBV3_DOCKER_MEMORY_MB:-$job_mb}" FBV3_DOCKER_CPUS="${FBV3_DOCKER_CPUS:-$FBV3_CPUS}"
[[ "$FBV3_DOCKER_MEMORY_MB" =~ ^[0-9]+$ && "$FBV3_DOCKER_MEMORY_MB" -ge 6 ]] || { echo "Invalid FBV3_DOCKER_MEMORY_MB." >&2; exit 2; }
setup_mb=4096
[[ "$profile" != small ]] || setup_mb=1024
setup_mb="${FBV3_SETUP_MEMORY_MB:-$setup_mb}"
[[ "$setup_mb" =~ ^[0-9]+$ && "$setup_mb" -ge 6 ]] || { echo "Invalid FBV3_SETUP_MEMORY_MB." >&2; exit 2; }
(( setup_mb <= available_mb )) || setup_mb=$available_mb
setup_quota="$(awk -v cpu="$FBV3_DOCKER_CPUS" -v cap="$default_cpus" 'BEGIN {if(cpu !~ /^[0-9]+([.][0-9]+)?$/ || cpu+0<0.01) exit 1; if(cpu>cap) cpu=cap; printf "%.0f", cpu*100000}')" || { echo "Invalid FBV3_DOCKER_CPUS." >&2; exit 2; }
existing="$("${compose[@]}" ps -aq toolbox)"
if [[ -n "$existing" ]]; then
    mounted="$(docker inspect --format '{{index .Config.Labels "org.fuzzingbrain.workspace"}}' "$existing")"
    if [[ "$mounted" != "$FBV3_WORKSPACE" ]]; then
        echo "Instance $instance belongs to $mounted. Use --workspace '$mounted' or a different --instance." >&2
        exit 2
    fi
    saved_profile="$(docker inspect --format '{{index .Config.Labels "org.fuzzingbrain.resource-profile"}}' "$existing")"
    if [[ "$action" != setup && "$saved_profile" != "$profile" && ( "$requested_profile" != auto || "$profile" == small ) ]]; then
        echo "Instance $instance uses a different resource profile. Run --profile $profile setup after its jobs finish, or choose another --instance." >&2; exit 2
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
    echo "FBv3 profile: $profile; toolbox $FBV3_MEMORY / $FBV3_CPUS CPU; jobs $FBV3_DOCKER_MEMORY_MB MiB / $FBV3_DOCKER_CPUS CPU." >&2
    build_help="$(docker buildx build --help 2>/dev/null || true)"
    if [[ "$build_help" == *--resource* ]]; then
        docker buildx build --load --platform linux/amd64 --target toolbox --resource "memory=${setup_mb}m" --resource "memory-swap=${setup_mb}m" --resource cpu-period=100000 --resource "cpu-quota=$setup_quota" -t "$FBV3_IMAGE" "$script_dir"
    else
        DOCKER_BUILDKIT=0 docker build --platform linux/amd64 --target toolbox --memory "${setup_mb}m" --memory-swap "${setup_mb}m" --cpu-period 100000 --cpu-quota "$setup_quota" -t "$FBV3_IMAGE" "$script_dir"
    fi
fi
if [[ -n "$existing" && "$action" != setup ]]; then
    running_image="$(docker inspect --format '{{.Image}}' "$existing" 2>/dev/null || true)"
    available_image="$(docker image inspect --format '{{.Id}}' "$FBV3_IMAGE" 2>/dev/null || true)"
    if [[ -n "$running_image" && -n "$available_image" && "$running_image" != "$available_image" ]]; then
        echo "Instance $instance still uses an older toolbox image. Run setup after its jobs finish to apply the available update." >&2
    fi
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
[[ -z "${FBV3_LOCAL_URL:-}" ]] || policy_env+=(--env FBV3_LOCAL_URL)
[[ -z "${FBV3_LOCAL_MODEL:-}" ]] || policy_env+=(--env FBV3_LOCAL_MODEL)
[[ -z "${FBV3_LOCAL_API_KEY:-}" ]] || policy_env+=(--env FBV3_LOCAL_API_KEY)
case "$action" in
    scan|run|check|triage|feedback|sync-feedback|policy|resume)
        [[ -z "${GH_TOKEN:-}" ]] || policy_env+=(--env GH_TOKEN)
        [[ -z "${GITHUB_TOKEN:-}" ]] || policy_env+=(--env GITHUB_TOKEN)
        ;;
esac
export FBV3_COMMAND_LAUNCHER="$script_dir/fbv3.sh" FBV3_COMMAND_INSTANCE="$instance" FBV3_COMMAND_PROFILE="$profile"
exec "${compose[@]}" exec ${tty[@]+"${tty[@]}"} ${policy_env[@]+"${policy_env[@]}"} --env FBV3_COMMAND_SHELL=bash --env FBV3_COMMAND_LAUNCHER --env FBV3_COMMAND_INSTANCE --env FBV3_COMMAND_PROFILE --user fbv3 --workdir /workspace toolbox fbv3-container "$@"
