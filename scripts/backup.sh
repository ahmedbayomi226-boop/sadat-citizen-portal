#!/bin/bash
# Usage: DATABASE_URL=... STORAGE_DIR=... scripts/backup.sh /path/to/backups
# Creates <dir>/sadat-<UTC time>.dump (database) and .files.tgz (uploads), then verifies the dump can be read.
set -euo pipefail
: "${DATABASE_URL:?}"; : "${STORAGE_DIR:?}"; out=${1:?backup dir}
mkdir -p "$out"; ts=$(date -u +%Y%m%dT%H%M%SZ)
pg_dump --format=custom --no-owner "$DATABASE_URL" -f "$out/sadat-$ts.dump"
tar czf "$out/sadat-$ts.files.tgz" -C "$(dirname "$STORAGE_DIR")" "$(basename "$STORAGE_DIR")"
pg_restore --list "$out/sadat-$ts.dump" >/dev/null
sha256sum "$out"/sadat-$ts.* > "$out/sadat-$ts.sha256"
echo "backup ok: $out/sadat-$ts"
