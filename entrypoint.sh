#!/bin/sh
# Entrypoint: honour PUID/PGID (Unraid convention), then drop privileges.
# The container starts as root only to fix /config ownership and remap the
# service user; the supervisor/bridge/rclone all run as PUID:PGID.
set -eu

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"

if [ "$(id -u)" = "0" ]; then
  if [ "$PUID" != "0" ]; then
    # Remap the bundled user/group to the requested ids.
    if [ "$(id -g nlbackup)" != "$PGID" ]; then
      groupmod -o -g "$PGID" nlbackup 2>/dev/null || true
    fi
    if [ "$(id -u nlbackup)" != "$PUID" ]; then
      usermod -o -u "$PUID" nlbackup 2>/dev/null || true
    fi
    mkdir -p /config
    # Only chown what is not already owned correctly (staging can be large).
    find /config -xdev \( ! -user "$PUID" -o ! -group "$PGID" \) \
      -exec chown "$PUID:$PGID" {} + 2>/dev/null || true
    exec setpriv --reuid="$PUID" --regid="$PGID" --clear-groups \
      --inh-caps=-all node /app/dist/src/supervisor.js "$@"
  fi
fi

exec node /app/dist/src/supervisor.js "$@"
