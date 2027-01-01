#!/usr/bin/env bash
# Scans the newest openssh-portable for up to 6 hours. Options you add are used instead of the ones below.
# Before: start Docker and put your OpenAI API key in FBV3_API_KEY. The run costs at most 100 US dollars.
# Without approved Daybreak access, take --daybreak out.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../../v3-agentic-research"
./fbv3.sh setup
exec ./fbv3.sh scan https://github.com/openssh/openssh-portable.git --language c \
    --mode medium --backend api --api-model gpt-6-sol --daybreak --cost-limit 100 \
    --max-lgs 10 --max-agents 10 --time-limit 6h "$@"
