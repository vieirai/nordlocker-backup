#!/bin/bash
# Example Unraid User Script: run a backup now and report through Unraid's
# notification system (which can forward to Telegram etc.).
#
# The container's own scheduler + NOTIFY_WEBHOOK_URL is the normal path;
# this wrapper is for people who prefer Unraid User Scripts scheduling, or
# who want Unraid-native notifications. If you use this on a schedule, set
# BACKUP_SCHEDULE=none in the container so backups don't run twice.
#
# Install: Unraid > Settings > User Scripts > Add New Script, paste this,
# set a cron schedule there. Adjust CONTAINER if you renamed it.
set -u
CONTAINER="${CONTAINER:-nordlocker-backup}"
NOTIFY=/usr/local/emhttp/webGui/scripts/notify

output=$(docker exec "$CONTAINER" nordlocker-backup backup 2>&1)
rc=$?
# Last run-finished summary line, if present.
summary=$(printf '%s\n' "$output" | grep '"event":"run-finished"' | tail -1 \
  | sed -E 's/.*"summary":"([^"]*)".*/\1/' | cut -c1-300)
[ -z "$summary" ] && summary="backup rc=$rc (see container logs)"

if [ "$rc" -eq 0 ]; then
  "$NOTIFY" -e "NordLocker Backup" -s "Backup complete" \
    -d "$summary" -i normal -m "$summary" >/dev/null 2>&1 || true
else
  "$NOTIFY" -e "NordLocker Backup" -s "Backup FAILED" \
    -d "$summary" -i alert -m "$summary" >/dev/null 2>&1 || true
fi
exit "$rc"
