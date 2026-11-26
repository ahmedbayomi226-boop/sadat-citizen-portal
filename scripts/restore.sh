#!/bin/bash
# Usage: TARGET_DATABASE_URL=... scripts/restore.sh <dump> <files.tgz> <restore storage parent dir>
# Restores into an EMPTY database. Never point it at the live database.
set -euo pipefail
: "${TARGET_DATABASE_URL:?}"; dump=${1:?dump}; files=${2:?files tgz}; dest=${3:?dir}
pg_restore --no-owner --exit-on-error -d "$TARGET_DATABASE_URL" "$dump"
mkdir -p "$dest"; tar xzf "$files" -C "$dest"
echo "restore ok"
