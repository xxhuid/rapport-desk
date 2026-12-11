#!/usr/bin/env bash
# Daily backup of the signaling database (milestones 2.3 / 2.13).
#
# Takes a consistent copy of $RAPPORT_STATE_DIR/data/signal.db with SQLite's
# online backup (safe while the server runs), checks it, compresses it, keeps
# BACKUP_KEEP_DAYS days locally and copies it off-host with scp.
#
# Run as root (from cron, see deploy/README.md section 8). Settings, all
# optional except BACKUP_REMOTE, in $RAPPORT_STATE_DIR/backup.env:
#   BACKUP_REMOTE=user@backup-host:/srv/rapport-backups/   (scp target)
#   BACKUP_SSH_KEY=/root/.ssh/rapport_backup               (private key)
#   BACKUP_LOCAL_DIR=/srv/rapport/backups
#   BACKUP_KEEP_DAYS=30
#
# Exit status: 0 = local and off-host copy done; 1 = failed; 3 = local copy
# done but no off-host copy (BACKUP_REMOTE unset or scp failed).
set -euo pipefail
umask 077

STATE_DIR="${RAPPORT_STATE_DIR:-/srv/rapport}"
CONF="$STATE_DIR/backup.env"
if [[ -f "$CONF" ]]; then
    # shellcheck source=/dev/null
    . "$CONF"
fi
DB="$STATE_DIR/data/signal.db"
LOCAL_DIR="${BACKUP_LOCAL_DIR:-$STATE_DIR/backups}"
KEEP_DAYS="${BACKUP_KEEP_DAYS:-30}"
REMOTE="${BACKUP_REMOTE:-}"
SSH_KEY="${BACKUP_SSH_KEY:-}"
# The container's user; the copy is made as this user so SQLite never
# creates root-owned -wal/-shm files the server could not open afterwards.
DB_UID=65532

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) backup: $*"; }
die() { log "ERROR: $*"; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"
command -v sqlite3 >/dev/null || die "sqlite3 not installed (apt install sqlite3)"
command -v setpriv >/dev/null || die "setpriv not found (util-linux)"
[[ -f "$DB" ]] || die "$DB not found"

mkdir -p "$LOCAL_DIR"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chown "$DB_UID:$DB_UID" "$work"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
copy="$work/signal.db"
setpriv --reuid="$DB_UID" --regid="$DB_UID" --clear-groups \
    sqlite3 "$DB" ".timeout 10000" ".backup '$copy'" \
    || die "sqlite3 .backup failed"

check="$(sqlite3 "$copy" "PRAGMA integrity_check;")"
[[ "$check" == "ok" ]] || die "integrity check of the copy failed: $check"
tables="$(sqlite3 "$copy" "SELECT count(*) FROM sqlite_master WHERE type = 'table';")"

out="$LOCAL_DIR/signal-$stamp.db.gz"
gzip -9 -c "$copy" > "$out.part"
mv "$out.part" "$out"
(cd "$LOCAL_DIR" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256")
log "local copy $out ($(stat -c %s "$out") bytes, $tables tables)"

find "$LOCAL_DIR" -maxdepth 1 -name 'signal-*.db.gz*' -mtime +"$KEEP_DAYS" -delete

if [[ -z "$REMOTE" ]]; then
    log "WARNING: BACKUP_REMOTE not set; no off-host copy"
    exit 3
fi
ssh_opts=(-o BatchMode=yes -o ConnectTimeout=20)
if [[ -n "$SSH_KEY" ]]; then
    ssh_opts+=(-i "$SSH_KEY")
fi
if scp -q "${ssh_opts[@]}" "$out" "$out.sha256" "$REMOTE"; then
    log "copied to $REMOTE"
else
    log "WARNING: copy to $REMOTE failed; local copy kept"
    exit 3
fi
