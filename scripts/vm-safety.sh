#!/usr/bin/env bash
# vm-safety.sh — deadman switch that restores DNS even if we get
# disconnected or something crashes.
# Author: Maifee Ul Asad <maifeeulasad@gmail.com>
#
# Usage:
#   ./vm-safety.sh arm   [minutes]   # schedule the revert
#   ./vm-safety.sh cancel            # cancel a pending revert
#   ./vm-safety.sh status            # show scheduled job
#
# What "revert" does:
#   - Restores /etc/resolv.conf from /root/.ddns-backup/resolv.conf
#     (if that backup exists).
#   - Re-enables systemd-resolved (if previously disabled).
#
# The revert job runs under `at`, which survives this shell closing,
# the SSH session dropping, and (importantly) the r-ddns process dying.
set -euo pipefail

BACKUP_DIR="/root/.ddns-backup"
REVERT_SCRIPT="$BACKUP_DIR/revert.sh"
JOB_FILE="$BACKUP_DIR/job.id"

need_root() {
  if [[ $EUID -ne 0 ]]; then
    echo "re-run with sudo" >&2
    exit 1
  fi
}

ensure_at() {
  if ! command -v at >/dev/null 2>&1; then
    echo "installing 'at' (required for the deadman timer)…" >&2
    apt-get update -qq && apt-get install -y -qq at
    systemctl enable --now atd >/dev/null 2>&1 || true
  fi
}

write_revert_script() {
  mkdir -p "$BACKUP_DIR"
  cat > "$REVERT_SCRIPT" <<'EOF'
#!/usr/bin/env bash
# auto-generated revert; restores pre-ddns DNS configuration.
set -eu
BACKUP_DIR="/root/.ddns-backup"

# Stop any ddns-resolver instance; non-fatal if nothing is running.
pkill -f ddns-resolver || true
pkill -f ddns-node     || true

# Restore resolv.conf.
if [[ -f "$BACKUP_DIR/resolv.conf" ]]; then
  # If the target is a symlink (as under systemd-resolved) restore to
  # the backed-up path; otherwise just overwrite.
  if [[ -L /etc/resolv.conf ]]; then
    cp -f "$BACKUP_DIR/resolv.conf" /etc/resolv.conf.ddns-restore
    mv -f /etc/resolv.conf.ddns-restore /etc/resolv.conf
  else
    cp -f "$BACKUP_DIR/resolv.conf" /etc/resolv.conf
  fi
fi

# Restart systemd-resolved if we had it before and stopped it.
if [[ -f "$BACKUP_DIR/had-resolved" ]]; then
  systemctl start systemd-resolved || true
fi

logger -t ddns-revert "DNS configuration restored"
EOF
  chmod 0755 "$REVERT_SCRIPT"
}

cmd_arm() {
  need_root
  ensure_at
  mkdir -p "$BACKUP_DIR"

  # One-shot backup: only write if not already present.
  if [[ ! -f "$BACKUP_DIR/resolv.conf" ]]; then
    cp -L /etc/resolv.conf "$BACKUP_DIR/resolv.conf"
    echo "backed up /etc/resolv.conf -> $BACKUP_DIR/resolv.conf"
  else
    echo "existing backup kept at $BACKUP_DIR/resolv.conf"
  fi
  if systemctl is-active --quiet systemd-resolved; then
    touch "$BACKUP_DIR/had-resolved"
  fi

  write_revert_script

  local minutes="${1:-15}"
  # Cancel any prior job first.
  if [[ -f "$JOB_FILE" ]]; then
    local old; old="$(cat "$JOB_FILE")"
    atrm "$old" 2>/dev/null || true
  fi

  local jobid
  jobid="$(echo "$REVERT_SCRIPT" | at now + "$minutes" minutes 2>&1 | awk '/^job [0-9]+/ {print $2}')"
  echo "$jobid" > "$JOB_FILE"
  echo "deadman armed: DNS will auto-revert in $minutes minutes (at job $jobid)"
  echo "cancel with: sudo $0 cancel"
}

cmd_cancel() {
  need_root
  if [[ -f "$JOB_FILE" ]]; then
    local jobid; jobid="$(cat "$JOB_FILE")"
    atrm "$jobid" 2>/dev/null && echo "cancelled at job $jobid" || echo "job $jobid already gone"
    rm -f "$JOB_FILE"
  else
    echo "no armed job"
  fi
}

cmd_status() {
  if [[ -f "$JOB_FILE" ]]; then
    local jobid; jobid="$(cat "$JOB_FILE")"
    echo "armed, job id: $jobid"
    at -l 2>/dev/null | grep -E "^${jobid}\b" || echo "  (job no longer in queue — may have fired)"
  else
    echo "no armed job"
  fi
  if [[ -f "$BACKUP_DIR/resolv.conf" ]]; then
    echo "backup present: $BACKUP_DIR/resolv.conf"
  fi
}

cmd_revert_now() {
  need_root
  bash "$REVERT_SCRIPT"
}

case "${1:-}" in
  arm)        shift; cmd_arm "$@" ;;
  cancel)     cmd_cancel ;;
  status)     cmd_status ;;
  revert-now) cmd_revert_now ;;
  *)
    echo "usage: $0 {arm [minutes] | cancel | status | revert-now}" >&2
    exit 2
    ;;
esac
