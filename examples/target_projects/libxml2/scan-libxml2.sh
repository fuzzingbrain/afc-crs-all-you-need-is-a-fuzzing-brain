#!/usr/bin/env bash
# Scans the newest libxml2 for up to 9 hours. Options you add are used instead of the ones below.
# Before: start Docker and your local model at http://127.0.0.1:8080/v1 (another address: add --local-url URL).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../../v3-agentic-research"
./fbv3.sh setup
exec ./fbv3.sh scan https://gitlab.gnome.org/GNOME/libxml2.git --language c \
    --mode directed --backend local \
    --max-lgs 10 --time-limit 9h "$@"
