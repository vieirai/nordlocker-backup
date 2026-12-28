#!/bin/bash
# Unraid host-side notification watcher for nordlocker-backup.
#
# The container scheduler stays authoritative. This script only polls
# /config/last-{backup,archive,check}.json and forwards new results to
# Unraid's notification system (Telegram etc.):
#   - any failure: alert
#   - archive/check success: normal (weekly summary)
#   - backup success: silent (daily; log/status only)
#
# Install as an Unraid User Script on a frequent custom schedule, e.g.
# every minute:  * * * * *
# Adjust the two paths if your /config mount differs. State is kept
# outside /config so the archive does not churn it; each run identity
# (kind + timestamps + status + summary hash) is notified exactly once.
# A run is marked seen only after Unraid notify succeeds (or when the
# policy above says it is silent), and state updates are atomic.
set -u

CONFIG_DIR="${NL_NOTIFY_CONFIG_DIR:-/mnt/cache/appdata/nordlocker-backup/config}"
STATE_FILE="${NL_NOTIFY_STATE_FILE:-/mnt/cache/appdata/nordlocker-backup/notify-state.json}"
NOTIFY="${NL_NOTIFY_CMD:-/usr/local/emhttp/webGui/scripts/notify}"
LOCK_FILE="${STATE_FILE}.lock"

mkdir -p "$(dirname "$STATE_FILE")"
exec 9>"$LOCK_FILE"
flock -n 9 || exit 0

[ -f "$STATE_FILE" ] || printf '{}\n' >"$STATE_FILE"
jq -e 'type == "object"' "$STATE_FILE" >/dev/null 2>&1 || {
  echo "notify watcher: state file is not a JSON object: $STATE_FILE" >&2
  exit 1
}

state=$(cat "$STATE_FILE")
changed=0

for kind in backup archive check; do
  file="$CONFIG_DIR/last-$kind.json"
  [ -f "$file" ] || continue
  status=$(jq -r '.status // empty' "$file" 2>/dev/null) || continue
  summary=$(jq -r '.summary // empty' "$file" 2>/dev/null) || continue
  started=$(jq -r '.startedAt // empty' "$file" 2>/dev/null) || continue
  finished=$(jq -r '.finishedAt // empty' "$file" 2>/dev/null) || continue
  [ -n "$status" ] && [ -n "$finished" ] || continue

  identity=$(printf '%s|%s|%s|%s|%s' \
    "$kind" "$started" "$finished" "$status" "$summary" \
    | sha256sum | cut -d' ' -f1)
  seen=$(printf '%s' "$state" | jq -r --arg k "$kind" '.[$k] // empty')
  [ "$seen" = "$identity" ] && continue

  notify=0
  importance=normal
  subject="NordLocker $kind complete"
  if [ "$status" != "success" ]; then
    notify=1
    importance=alert
    subject="NordLocker $kind FAILED"
  elif [ "$kind" != "backup" ]; then
    notify=1
  fi

  if [ "$notify" -eq 1 ]; then
    message=$(printf '%s' "$summary" | cut -c1-500)
    if ! "$NOTIFY" -e "NordLocker Backup" -s "$subject" \
        -d "$message" -i "$importance" -m "$message" >/dev/null 2>&1; then
      echo "notify watcher: Unraid notify failed for $kind $finished" >&2
      continue
    fi
    echo "notify watcher: notified $kind $status finished $finished"
  else
    echo "notify watcher: recorded silent $kind $status finished $finished"
  fi

  state=$(printf '%s' "$state" | jq --arg k "$kind" --arg v "$identity" \
    '.[$k] = $v')
  changed=1
done

if [ "$changed" -eq 1 ]; then
  tmp="${STATE_FILE}.tmp.$$"
  printf '%s\n' "$state" >"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$STATE_FILE"
fi
exit 0
