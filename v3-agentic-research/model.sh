#!/usr/bin/env bash
set -euo pipefail
memory_kib() {
    if [[ -r /proc/meminfo ]]; then
        awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo
    elif command -v sysctl >/dev/null 2>&1; then
        sysctl -n hw.memsize 2>/dev/null | awk '{printf "%.0f\n", $1/1024}' || echo 0
    else
        echo 0
    fi
}
model_repo() {
    if [[ -n "${FBV3_MODEL_REPO:-}" ]]; then
        echo "$FBV3_MODEL_REPO"
    else
        echo 'ggml-org/Qwen4-35B-A3B-GGUF:Q4_K_M'
    fi
}
check_model_capacity() {
    if [[ -z "${FBV3_MODEL_REPO:-}" && "$(memory_kib)" -lt 50331648 ]]; then
        echo 'The default 35B model requires a larger host. No smaller model was selected automatically.' >&2
        echo 'Run model info, then explicitly set FBV3_MODEL_REPO to the model you want to evaluate.' >&2
        return 2
    fi
}
model_threads() {
    if [[ -n "${FBV3_MODEL_THREADS:-}" ]]; then
        echo "$FBV3_MODEL_THREADS"
        return
    fi
    local count
    count="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
    [[ "$count" -le 8 ]] || count=8
    echo "$count"
}
action="${1:---help}"
[[ $# == 0 ]] || shift
case "$action" in
    info)
        echo 'Local model capacity'
        if [[ -r /proc/meminfo ]]; then
            awk '/^MemTotal:/ {printf "RAM total: %.1f GiB\n", $2/1048576} /^MemAvailable:/ {printf "RAM available now: %.1f GiB\n", $2/1048576}' /proc/meminfo
        elif command -v sysctl >/dev/null 2>&1; then
            sysctl -n hw.memsize | awk '{printf "RAM total: %.1f GiB\n", $1/1073741824}'
        fi
        df -Pk "$HOME" | awk 'NR==2 {printf "Free disk at home: %.1f GiB\n", $4/1048576}'
        echo "Selected: $(model_repo)"
        echo 'Analysis quality: not yet qualified against the Claude and Codex reference suite.'
        echo 'Qwen4-35B-A3B Q4_K_M: approximately 33 GB of weights.'
        echo 'Smaller option: ggml-org/Qwen3.5-4B-GGUF:Q4_K_M (approximately 3.1 GB of weights).'
        echo 'Inference also needs context memory. Reserve separate memory for Docker and project builds.'
        ;;
    install)
        command -v curl >/dev/null || { echo 'Install curl first.' >&2; exit 2; }
        installer="$(mktemp "${TMPDIR:-/tmp}/fbv3-llama-install.XXXXXX")"
        trap 'rm -f -- "$installer"' EXIT
        curl --fail --location --show-error --silent https://llama.app/install.sh -o "$installer"
        sh "$installer"
        ;;
    pull|serve)
        check_model_capacity
        if command -v llama >/dev/null 2>&1; then
            binary="$(command -v llama)"
        elif [[ -x "$HOME/.local/bin/llama" ]]; then
            binary="$HOME/.local/bin/llama"
        else
            echo 'Run ./fbv3.sh model install first, or install llama.cpp and put llama on PATH.' >&2
            exit 2
        fi
        if [[ "$action" == pull ]]; then
            exec "$binary" download -hf "$(model_repo)" --no-mmproj "$@"
        fi
        echo 'Starting the model on this computer. The first run downloads its weights. Press Ctrl-C to stop.' >&2
        echo "API: http://${FBV3_MODEL_BIND:-127.0.0.1}:${FBV3_MODEL_PORT:-8080}/v1" >&2
        exec "$binary" serve -hf "$(model_repo)" \
            --host "${FBV3_MODEL_BIND:-127.0.0.1}" --port "${FBV3_MODEL_PORT:-8080}" \
            --ctx-size "${FBV3_MODEL_CONTEXT:-16384}" --parallel 1 --threads "$(model_threads)" --no-mmproj "$@"
        ;;
    status)
        status_host="${FBV3_MODEL_BIND:-127.0.0.1}"
        [[ "$status_host" != 0.0.0.0 ]] || status_host=127.0.0.1
        curl --fail --show-error --silent --noproxy '*' \
            "${FBV3_LOCAL_URL:-http://${status_host}:${FBV3_MODEL_PORT:-8080}/v1}/models"
        echo
        ;;
    --help|-h|help)
        echo 'Usage: fbv3.sh model info|install|pull|serve|status'
        echo 'Runs llama.cpp on the host. Stop the foreground server with Ctrl-C.'
        echo 'Settings: FBV3_MODEL_REPO, FBV3_MODEL_BIND, FBV3_MODEL_PORT, FBV3_MODEL_CONTEXT, FBV3_MODEL_THREADS.'
        echo 'For Docker connections on Linux, bind to the Docker host gateway address. See docs/local-models.md.'
        ;;
    *) echo "Unknown model command: $action" >&2; exit 2 ;;
esac
