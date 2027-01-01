#!/usr/bin/env bash
# Scans the newest libmodulemd for up to 6 hours. Options you add are used instead of the ones below.
# Before: start Docker and put your Claude API key in FBV3_API_KEY. The run costs at most 100 US dollars.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../../v3-agentic-research"
./fbv3.sh setup
exec ./fbv3.sh scan https://github.com/fedora-modularity/libmodulemd.git --language c \
    --mode medium --backend api --api-model claude-sonnet-5-6 --cost-limit 100 \
    --max-lgs 5 --max-agents 10 --time-limit 6h "$@"
