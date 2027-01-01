#!/usr/bin/env bash
# Scans the newest libtirpc for up to 6 hours. Options you add are used instead of the ones below.
# Before: start Docker and put your Claude API key in FBV3_API_KEY. The run costs at most 90 US dollars.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../../v3-agentic-research"
./fbv3.sh setup
# The project is only offered over git://, and its INSTALL is a link that leaves the source folder.
source=$PWD/runs/sources/$(date +%Y%m%d-%H%M%S)/libtirpc
git clone git://git.linux-nfs.org/projects/steved/libtirpc.git "$source"
rm "$source/INSTALL" && touch "$source/INSTALL"
exec ./fbv3.sh scan "$source" --language c \
    --mode medium --backend api --api-model claude-sonnet-5-6 --cost-limit 90 \
    --max-lgs 5 --max-agents 10 --time-limit 6h "$@"
