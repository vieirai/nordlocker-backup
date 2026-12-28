# Testing nordlocker-backup before trusting it

Two levels: (1) dummy-folder smoke test for a fresh install, and
(2) test-then-migrate plan for replacing an existing NordLocker bridge
setup with this container. **Never run two bridge sessions against the
same token state at once** — they race on token renewal and can kill the
renew chain. Every step below respects that.

## 1. Dummy-folder smoke test (fresh install)

Goal: prove login, copy, skip-on-rerun, check, versioning, archive,
prune dry-run, and scheduling against throwaway data before real shares
are mounted.

```bash
# Dummy source + isolated config, test remote prefix only.
mkdir -p /mnt/user/appdata/nordlocker-backup-test/dummy-src/sub
head -c 5000000 /dev/urandom > /mnt/user/appdata/nordlocker-backup-test/dummy-src/big.bin
echo hello > /mnt/user/appdata/nordlocker-backup-test/dummy-src/sub/hello.txt

docker run -d --name nordlocker-backup-test --restart no \
  -e NORDLOCKER_USERNAME="you@example.com" \
  -e NORDLOCKER_PASSWORD="..." \
  -e TZ="Europe/London" \
  -e PUID=99 -e PGID=100 \
  -e BACKUP_SOURCES="/backup/dummy:nordlocker-backup-test/dummy" \
  -e ARCHIVE_SOURCES="/backup/dummy:nordlocker-backup-test/archive" \
  -e PRUNE_ENABLED=false \
  -v /mnt/user/appdata/nordlocker-backup-test/config:/config \
  -v /mnt/user/appdata/nordlocker-backup-test/dummy-src:/backup/dummy:ro \
  vieirai/nordlocker-backup:latest
```

Checklist:

- [ ] `docker logs nordlocker-backup-test` shows asset fetch (first run),
      env login, `bridge-ready`, effective config with secrets redacted.
- [ ] Healthcheck green: `docker inspect -f '{{.State.Health.Status}}' nordlocker-backup-test`
- [ ] `docker exec nordlocker-backup-test nordlocker-backup quota` sane.
- [ ] `docker exec nordlocker-backup-test nordlocker-backup backup`
      uploads both files; verify in official NordLocker Web Access under
      `nordlocker-backup-test/dummy`.
- [ ] Re-run `backup`: everything skips (sidecar mtime/hash working).
- [ ] `docker exec nordlocker-backup-test nordlocker-backup check` passes.
- [ ] Change `hello.txt`, re-run `backup`: succeeds, old version appears
      under `.versions/<date>/nordlocker-backup-test/dummy/sub/` in Web
      Access (versioning on). Delete nothing.
- [ ] `docker exec nordlocker-backup-test nordlocker-backup archive`:
      dated set `nordlocker-backup-test/archive/<today>/` with
      `chunk-000` + `manifest.json`; download chunk, `zstd -d | tar -tf -`
      lists the dummy files.
- [ ] `docker exec nordlocker-backup-test nordlocker-backup prune`
      (dry-run) — with `PRUNE_ENABLED=false` it must refuse clearly.
      Then recreate with `PRUNE_ENABLED=true` + a second dummy dated set
      if you want to see a real soft-delete; verify the old set lands in
      trash in Web Access and the latest stays.
- [ ] Schedule: set `BACKUP_SCHEDULE` a few minutes ahead, confirm the
      scheduled run fires and logs `run-finished`.
- [ ] Notification: point `NOTIFY_WEBHOOK_URL` at a test receiver,
      force a failure (e.g. unmount source), confirm one failure POST.
- [ ] Cleanup: `docker rm -f nordlocker-backup-test`, delete the test
      config dir, delete `nordlocker-backup-test` in Web Access manually
      (the container deliberately cannot).

## 2. Test-then-migrate from an existing bridge setup

For replacing a hand-rolled bridge + rclone sidecar + host scripts with
this single container, preserving remote paths and sidecar meta so
nothing re-uploads.

**Constraints**

- Never run the new container with a copy of the live token state while
  the live bridge is running (token-renew race). The test window pauses
  the live setup.
- Pick a window away from scheduled backups (e.g. not near the daily
  02:30 run or the weekly archive).
- Original state stays untouched until migration is proven; rollback is
  always "stop new, start old".

**Phase A — prepare (live setup still running)**

1. Build/pull the new image; `nordlocker-backup validate` with the
   intended env (see README table) to catch config errors offline.
2. Prepare the new appdata dir and compose/template, but do not start it.
   Map behaviours 1:1 to env vars: copy sources/schedules, archive
   sources/schedule/retention/prune, versioning, transfers/checkers,
   timezone, notifications (webhook vs host notify wrapper — pick one,
   not both, or you will get duplicate alerts).
3. Confirm the new container will use the **same remote paths** as the
   old setup and that `bridge-meta.json` will be carried over, so
   unchanged files skip instead of 409/re-upload.

**Phase B — dummy test window (live setup paused)**

4. Stop the live bridge + rclone sidecar (and disable/pause host backup
   scripts/User Scripts so nothing fires mid-test).
5. Copy state to the new config dir (original untouched):
   `nordlocker-token.json`, `identity.json`, `device-key.json`,
   `bridge-meta.json`, `bridge-token.txt` — mode 600, correct owner.
   Do not copy credential files or raw-key rollbacks. The OPFS cache
   (`opfs/`, minus `.web-locks/`) MUST be copied too: without it the
   existing device cannot unlock ("Local device data was not found in
   the cache", verified 2026-12-26) and would need a fresh device
   registration/login instead.
6. Start the new container with **dummy source + test remote prefix**
   only (Section 1 checklist), using the copied state. This proves the
   copied state, asset fetch, bridge, rclone, versioning, archive, and
   prune dry-run on the real account without touching production paths.
7. Stop the new container. Decide: roll back (restart live setup,
   confirm healthy + quota, done) or migrate (Phase C). Either way,
   exactly one session runs at a time.

**Phase C — migrate**

8. With live setup still stopped, point the new container at the real
   sources/remote paths/schedules (env only; state already in place).
9. Start it. Verify: `bridge-ready`, healthcheck green, `status` config
   matches intent, `quota` matches pre-migration figures.
10. Run one manual `backup`: expect mostly skips (sidecar carried over),
    only genuinely changed files upload. Then `check` on at least one
    source. Investigate any mass re-upload/409 storm before proceeding —
    that means meta or remote paths did not carry over.
11. Run one manual `archive` if the weekly set is due soon, or verify
    with `prune` dry-run that retention sees existing dated sets
    correctly (keep latest, older listed). Do not force a real prune
    until the first new archive set verifies.
12. Rewire notifications (webhook or host wrapper), disable old host
    scripts, and confirm a test failure/success notification arrives
    exactly once.
13. **Keep old containers/state intact as rollback** until the new
    container completes at least one real scheduled daily run verified
    (log `run-finished` success + spot-check in Web Access). Only then
    retire the old setup — as a separate, explicit decision.
14. Rollback at any point: stop new container, start old bridge +
    sidecar, re-enable host scripts, confirm healthy. Token state in
    the new config may be newer (renewed); if rollback happens after
    the new container renewed, copy the token file back first, with
    both stopped.

## Offline tests (repo)

```bash
npm ci          # devDependencies (typescript, @types/node)
npm test        # tsc build + config/cron/prune/versioning/asset-fetch/unlock-helper
npm run check   # tsc --noEmit + shell/python syntax
```

These cover parsing, scope guards, and fail-closed asset handling with
mocked network/core. They do not prove live login, live backup, or the
Docker build — those are the dummy test above and a real `docker build`.
