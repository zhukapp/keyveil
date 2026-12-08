#!/usr/bin/env bash
# Consistent online WAL-safe SQLite backup for Keyveil
# NOTE: Backups are already AES-256-GCM encrypted at rest. NEVER store
# KEYVEIL_MASTER_KEY in the same bucket/folder as your DB backups!
set -euo pipefail

INSTALL_DIR="${KEYVEIL_INSTALL_DIR:-/opt/keyveil}"
BACKUP_DIR="${INSTALL_DIR}/backups"
RETENTION_DAYS="${KEYVEIL_BACKUP_RETENTION_DAYS:-14}"
STAMP="$(date -u +%Y%m%d-%H%M%S)"
OUT_FILE="${BACKUP_DIR}/keyveil-${STAMP}.db.gz"
TMP_IN_CONTAINER="/tmp/keyveil-backup-${STAMP}.db"

mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

# Use SQLite VACUUM INTO inside the running container for an atomic, WAL-safe snapshot
docker exec keyveil node -e '
  const { DatabaseSync } = require("node:sqlite");
  const db = new DatabaseSync(process.env.KEYVEIL_DB_PATH || "/data/keyveil.db", { readOnly: true });
  db.exec(`VACUUM INTO ${JSON.stringify(process.argv[1])}`);
  db.close();
' "${TMP_IN_CONTAINER}"

# Stream compressed backup out to host and remove temporary snapshot inside container
docker exec keyveil sh -c "gzip -c '${TMP_IN_CONTAINER}' && rm -f '${TMP_IN_CONTAINER}'" > "${OUT_FILE}"
chmod 600 "${OUT_FILE}"

# Prune backups older than retention window
find "${BACKUP_DIR}" -name 'keyveil-*.db.gz' -type f -mtime "+${RETENTION_DAYS}" -delete

echo "Backup written to ${OUT_FILE} ($(du -h "${OUT_FILE}" | cut -f1))"
