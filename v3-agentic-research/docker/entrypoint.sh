#!/usr/bin/env bash
set -euo pipefail
uid="${FBV3_UID:-10001}"
gid="${FBV3_GID:-10001}"
if [[ ! "$uid" =~ ^[0-9]+$ || ! "$gid" =~ ^[0-9]+$ || "$uid" == 0 || "$gid" == 0 ]]; then
    echo "FBV3_UID and FBV3_GID must be non-root numeric IDs" >&2
    exit 2
fi
groupmod -o -g "$gid" fbv3
usermod -o -u "$uid" -g fbv3 fbv3
usermod -aG docker fbv3
mkdir -p /home/fbv3
chown -R "$uid:$gid" /home/fbv3
export HOME=/home/fbv3
# Only an internal Unix socket is opened. The host Docker socket is not mounted.
# Docker's usual 172.17.0.1 is the computer itself, where a local model answers, so this engine takes another network.
exec dockerd-entrypoint.sh dockerd --host=unix:///var/run/docker.sock --group=docker --bip=10.213.0.1/20 "$@"
