# nordlocker-backup

Scheduled backups to [NordLocker](https://nordlocker.com) from Linux /
Unraid, in a single Docker container. NordLocker has no Linux client; this
project fills that gap for backup use.

> **Unofficial.** This project is not affiliated with, endorsed by, or
> supported by Nord Security / NordLocker. It talks to NordLocker using an
> unofficial client (see [How it works](#how-it-works)). That carries real
> risks: it may break when Nord ships a new web release, and using an
> unofficial client may violate Nord's terms and could put your account at
> risk. There is no warranty. **Do not make this your only copy of
> anything important** until you have tested restores yourself, and
> consider keeping a second backup elsewhere regardless.

Design principles, in order:

1. **Copy, never sync.** Backups are `rclone copy`. Deletes are disabled
   in the bridge (`DELETE` → 405), in rclone argument validation, and by
   omission everywhere else. The single exception is opt-in retention
   prune of dated archive sets (soft-delete only, hard-scoped).
2. **Fail closed.** Pinned Nord assets are hash-verified on every start;
   a mismatch refuses to run rather than substituting unverified code.
3. **Secrets stay in `/config`.** Nothing secret is baked into the image
   or this repo; proprietary Nord assets are fetched at first run, never
   redistributed.

## Quick start

Set username/password, mount your data read-only, point `BACKUP_SOURCES`
at it, start the container. It authenticates itself on startup — like the
NordVPN containers — no interactive login or state seeding needed for the
normal path:

```bash
docker run -d --name nordlocker-backup --restart unless-stopped \
  -e NORDLOCKER_USERNAME="you@example.com" \
  -e NORDLOCKER_PASSWORD="your-nord-account-password" \
  -e TZ="Europe/London" \
  -e BACKUP_SOURCES="/backup/photos:unraid/photos;/backup/documents:unraid/documents" \
  -v /mnt/user/appdata/nordlocker-backup:/config \
  -v /mnt/user/photos:/backup/photos:ro \
  -v /mnt/user/documents:/backup/documents:ro \
  vieirai/nordlocker-backup:latest
```

That backs up daily at 02:30 (in `TZ`) to `unraid/photos` and
`unraid/documents` in your vault. Watch it come up:

```bash
docker logs -f nordlocker-backup          # look for "bridge-ready"
docker exec nordlocker-backup nordlocker-backup status
docker exec nordlocker-backup nordlocker-backup quota
docker exec nordlocker-backup nordlocker-backup backup --dry-run
```

**Before trusting it with real data, run the dummy-folder smoke test in
[TESTING.md](TESTING.md).**

With compose (recommended; see [docker-compose.yml](docker-compose.yml)
for the fully commented version):

```bash
docker compose up -d
```

### Credentials, MFA, and the Cloud password

NordLocker differs from NordVPN in two ways that matter here:

- **Vault unlock.** Your files are end-to-end encrypted with a Cloud
  password. If yours is the same as your Nord Account password (common),
  username/password alone is enough. If it differs, also set
  `NORDLOCKER_CLOUD_PASSWORD`.
- **MFA.** If your Nord Account requires an authenticator code, unattended
  login needs `NORDLOCKER_TOTP_SECRET` (the base32 secret behind the QR
  code). Without it, the container logs/notifies a clear error and stops —
  it never loops. Alternatives: run the interactive login once (below);
  the resulting token state then auto-renews for as long as the container
  runs at least weekly, and MFA is only needed again if the 30-day renew
  chain dies.

Every credential also supports a Gluetun-style `*_SECRETFILE`
variant (file wins over the plain variable; `*_FILE` is accepted as an
alias), e.g. `NORDLOCKER_PASSWORD_SECRETFILE=/config/secrets/password`.
That is the safer option — see [Security model](#security-model). The
NordLocker **recovery key is never accepted or stored** by this tool.

Login behaviour: existing `/config` token state is always used first. Env
credentials log in only when state is missing or the renew chain has died,
at most once per container start, with a persistent backoff (6h doubling
to 24h) after failures, so a wrong password cannot lock your account.

Interactive alternative (no credentials in env at all):

```bash
docker compose stop   # main container must not hold a live session
docker compose run --rm nordlocker-backup login
docker compose up -d
```

It prompts for email, password, TOTP code (if MFA), and Cloud password,
registers the container as a device, and writes only mode-600 token /
identity / device-key state to `/config`. Passwords are never stored.

## What it backs up

### Copy backups (`BACKUP_SOURCES`)

Semicolon-separated `local:remote` pairs. Local paths are read-only
mounts under `/backup/`; remote paths are folders in your vault:

```
BACKUP_SOURCES=/backup/photos:unraid/photos;/backup/documents:unraid/documents
```

A source may carry its own comma-separated rclone excludes after a pipe,
for regenerable trees that exist on only one source:

```
BACKUP_SOURCES=/backup/photos:unraid/photos;/backup/immich-upload:unraid/immich-upload|encoded-video/**,thumbs/**
```

Each run is `rclone copy` with sidecar mtime/SHA1 tracking, so unchanged
files skip and `rclone check` can verify hashes. Changed files: with
`VERSIONING_ENABLED=true` (default) the old version moves to
`/.versions/<date>/<path>` and the copy succeeds; with it off, a changed
file fails with 409 by design (no overwrite, ever). Files deleted locally
are **not** deleted from the vault — this is a backup, not a sync. A 409
"already exists" from an earlier interrupted run is queued in
`/config/recheck-queue.txt` and verified by the next successful check,
not treated as a failure. If rclone shows no byte progress for
`BACKUP_STALL_TIMEOUT` (default 300s), the bridge is restarted and the
copy resumes (already-uploaded files skip).

### Dated archive sets (`ARCHIVE_SOURCES`) — appdata + flash

First-class use case: weekly appdata for **all** your containers, plus
the Unraid flash drive:

```
ARCHIVE_SOURCES=/backup/appdata:unraid/appdata;/backup/flash:unraid/flash
ARCHIVE_SCHEDULE=30 4 * * 0        # Sunday 04:30 (default)
ARCHIVE_RETENTION_KEEP=1           # keep latest set live (default)
PRUNE_ENABLED=true                 # soft-delete older sets
```

Each source becomes a dated set `unraid/appdata/<YYYY-MM-DD>/` containing
`chunk-000…` (tar → zstd, split at `ARCHIVE_CHUNK_SIZE`, default 1GiB)
plus `manifest.json` (chunk sizes/SHA-256), uploaded **last** — its
presence marks a complete set, and a same-date re-run is a no-op. After
upload, the set is verified (remote listing vs manifest, last chunk
downloaded back single-stream and hash-checked) before staging is
removed. Restore = download chunks in order, concatenate, `zstd -d`,
untar.

Database consistency, without stopping containers and **without
docker.sock** (which is root-equivalent and never required here):

- **SQLite** (`ARCHIVE_SQLITE_BACKUP=true`, default): every
  `*.db`/`*.sqlite*` in the archive source gets an online `.backup`
  (read-only source) + `quick_check` (the known Plex
  custom-collation/tokenizer diagnostic is a warning when `.backup`
  produced a non-empty copy; other check failures are strict by
  default); staged copies land in
  `<source>/_db-dumps/<relative path>` inside the archive, and the live
  db/`-wal`/`-shm`/`-journal` files are excluded so no torn copy is
  archived. `ARCHIVE_SQLITE_STRICT=true` (default) aborts the archive if
  a dump/check fails rather than silently archiving less.
- **Postgres** (`POSTGRES_DUMPS`): `pg_dump -Fc` over the network, e.g.
  `immich=immich-db:5432:immich:postgres@/config/secrets/immich-pg-password`
  (semicolon-separated for several; password file optional, or set
  `POSTGRES_PASSWORD`/`POSTGRES_PASSWORD_SECRETFILE`). Put DB containers on a
  shared Docker network with this container so hostnames resolve. Dumps
  land in `_db-dumps/postgres-<name>.dump`. Postgres dumps and the
  pre-archive hook attach to the **first** archive source only, so the
  normal appdata+flash layout does not duplicate them into the flash set.
  `POSTGRES_DUMP_GLOBALS=true` also tries `pg_dumpall --globals-only`
  (needs superuser; failure only warns). The image ships the
  PostgreSQL 19 client (from the PGDG apt repo; Debian bookworm's
  default is 15), so servers up to PG19 dump fine — pg_dump refuses a
  server newer than itself, while older servers are fine.
- **Pre-archive hook** (`PRE_ARCHIVE_HOOK=/config/hooks/pre-archive.sh`):
  your own executable, run before staging with `ARCHIVE_LOCAL`,
  `ARCHIVE_REMOTE`, `ARCHIVE_DATE`, `ARCHIVE_HOOK_OUTPUT_DIR` set; files
  written to the output dir are included as `_db-dumps/_hook-output/`.
  This is arbitrary code from `/config` — only point it at scripts you
  wrote.

Everything else is tarred while running: config files may be a few
seconds inconsistent with each other, never torn mid-file in a way that
matters for restore. That is the accepted limit versus stopping every
container weekly.

Exclusions: `ARCHIVE_DEFAULT_EXCLUDES=true` (default) drops
caches/logs/sockets/pids/tmp and this container's own staging/OPFS cache
if its `/config` lives inside the archived tree. `ARCHIVE_EXCLUDES` adds
comma/semicolon tar patterns. `ARCHIVE_EXCLUDE_ARTWORK=true` drops
re-downloadable artwork/metadata trees (`MediaCover`, `Metadata`,
`artwork`, `thumbs`, `encoded-video`, …), which dominate appdata size
for media servers — off by default, because a restore then loses custom
posters and needs a full re-scan.

**Flash warning:** mount **`/boot/config`**, not the whole `/boot`
device: the config tree is the part worth archiving, while the OS images
on the rest of the flash drive are re-downloadable. It contains secrets
(keys, config), so mount it read-only; the vault is end-to-end
encrypted, but treat the flash set as sensitive and protect `/config`
accordingly. The archive members are `flash/...` (the contents of
`/boot/config`); restore by extracting them back into `/boot/config`.

**Retention prune** only runs when `PRUNE_ENABLED=true` *and*
`ARCHIVE_SOURCES` is set *and* `ARCHIVE_RETENTION_KEEP >= 1` — the
retention default alone never deletes anything. Prune soft-deletes dated
sets beyond the latest kept, per archive source, only after the new set
uploaded and verified. Soft-deleted data sits in 30-day trash and
**still counts against quota until expiry**, so quota headroom needs to
cover roughly one extra set. Every prune writes a manifest to
`/config/prune-manifests/` before deleting anything. There is no
hard-delete path anywhere. Manual check: `nordlocker-backup prune`
(dry-run; `--apply` to execute).

## Configuration

All behaviour is env-var driven; nothing is hardcoded. Invalid values
(bad cron, bad source pair, prune without archives, …) fail startup with
a clear error, and the effective config is logged at startup with secrets
redacted (`docker logs`, `"event":"config"`). Run
`nordlocker-backup validate` to check a config without starting anything.

| Variable | Default | Meaning |
|---|---|---|
| `NORDLOCKER_USERNAME` | — | Nord Account email (primary credential) |
| `NORDLOCKER_PASSWORD` | — | Nord Account password |
| `NORDLOCKER_CLOUD_PASSWORD` | = password | Vault unlock password, if different |
| `NORDLOCKER_TOTP_SECRET` | — | Authenticator secret for unattended MFA re-login |
| `*_SECRETFILE` variants | — | Gluetun-style, e.g. `NORDLOCKER_PASSWORD_SECRETFILE=/config/secrets/pw` (file wins; `*_FILE` alias) |
| `PUID` / `PGID` | `1000` | Owner of `/config` (Unraid: `99`/`100`) |
| `TZ` | `UTC` | Schedule timezone, e.g. `Europe/London`. Optional |
| `BACKUP_SOURCES` | — | `local:remote;…` copy pairs, locals under `/backup/` |
| `BACKUP_SCHEDULE` | `30 2 * * *` | Copy cron (daily 02:30); `none` disables |
| `BACKUP_ON_START` | `false` | Also back up at container start |
| `VERIFY_AFTER_BACKUP` | `false` | `rclone check --one-way` after each copy |
| `CHECK_SCHEDULE` | — | Optional separate check cron |
| `ARCHIVE_SOURCES` | — | `local:remote;…` dated archive sets |
| `ARCHIVE_SCHEDULE` | `30 4 * * 0` | Archive cron (Sun 04:30); inert without sources; `none` = archive with backup run |
| `ARCHIVE_RETENTION_KEEP` | `1` | Dated sets kept live per source |
| `PRUNE_ENABLED` | `false` | Soft-delete older dated sets (see above) |
| `ARCHIVE_CHUNK_SIZE` | `1GiB` | Archive chunk size |
| `ARCHIVE_EXCLUDES` | — | Extra tar exclude patterns (comma/semicolon) |
| `ARCHIVE_DEFAULT_EXCLUDES` | `true` | Exclude caches/logs/sockets/tmp |
| `ARCHIVE_EXCLUDE_ARTWORK` | `false` | Exclude artwork/metadata trees |
| `ARCHIVE_SQLITE_BACKUP` | `true` | Online SQLite `.backup` in archives |
| `ARCHIVE_SQLITE_STRICT` | `true` | Abort archive on DB dump/check failure |
| `POSTGRES_DUMPS` | — | `name=host:port:db:user[@pwFile];…` |
| `POSTGRES_PASSWORD[_SECRETFILE]` | — | Fallback Postgres password |
| `POSTGRES_DUMP_GLOBALS` | `false` | Also `pg_dumpall --globals-only` |
| `PRE_ARCHIVE_HOOK` | — | Executable run before archive staging |
| `ARCHIVE_STAGING_DIR` | `/config/staging` | Archive staging (needs room for one set) |
| `REMOTE_ROOT` | — | Jail bridge to one vault folder, e.g. `unraid` (remotes then relative to it) |
| `VERSIONING_ENABLED` | `true` | Changed file → old node to `/.versions/<date>/` |
| `RCLONE_TRANSFERS` | `6` | Parallel transfers |
| `RCLONE_CHECKERS` | `16` | Parallel checkers |
| `RCLONE_RETRIES` | `5` | rclone retries |
| `RCLONE_EXTRA_ARGS` | — | Extra rclone args; delete/sync flags refused |
| `BRIDGE_MAX_CONCURRENT` | `16` | Bridge transfer concurrency |
| `NL_THREADS` | `4` | NLCore worker threads |
| `NOTIFY_WEBHOOK_URL` | — | POST JSON on backup/archive/check/login results |
| `NOTIFY_WEBHOOK_AUTH[_SECRETFILE]` | — | Authorization header for the webhook |
| `NOTIFY_ON_FAILURE` | `true` | Notify on failure |
| `NOTIFY_ON_SUCCESS` | `false` | Notify on success |
| `BACKUP_STALL_TIMEOUT` | `300` | Seconds without byte progress → restart bridge + resume (`0` off) |
| `BACKUP_STALL_RETRIES` | `3` | Stall recoveries per copy |
| `BRIDGE_TOKEN[_SECRETFILE]` | auto | Bridge basic-auth token; default generated into `/config` |
| `NL_FETCH_ASSETS` | `true` | First-run pinned-asset download (hash-verified) |
| `NL_LOGIN_DEVICE_KEY_MODE` | `sealed` | `sealed` or `raw` device-key storage (security model) |

Schedules are 5-field cron in `TZ`. With nothing set except credentials
and volumes, the container starts, authenticates, serves the bridge, and
logs a clear warning that no backups are configured — it does not crash.

### Commands

```bash
docker exec nordlocker-backup nordlocker-backup status   # config + last runs
docker exec nordlocker-backup nordlocker-backup quota
docker exec nordlocker-backup nordlocker-backup backup [--dry-run] [--source unraid/photos]
docker exec nordlocker-backup nordlocker-backup check [--source unraid/photos]
docker exec nordlocker-backup nordlocker-backup archive
docker exec nordlocker-backup nordlocker-backup prune    # dry-run; --apply executes
docker compose run --rm nordlocker-backup login          # interactive login
docker compose run --rm nordlocker-backup validate       # config check only
```

One-shot commands reuse the running bridge when exec'd into the serve
container; run standalone they start a temporary bridge. The CLI
wrapper drops `docker exec` (root by default) to `PUID:PGID`, so manual
commands do not leave root-owned state/log files behind. **Never run two
containers/sessions against the same `/config` at once** — they race on
token renewal. The container guards this with a session lock, but don't
test it.

## Unraid

1. **Docker tab → Add Container**, or use the template in
   [unraid/nordlocker-backup.xml](unraid/nordlocker-backup.xml)
   (Community Applications submission is a later step; until then, add
   the template URL manually or copy the compose settings).
   Repository: `vieirai/nordlocker-backup:latest`. No ports.
2. Paths: `/config` → `/mnt/user/appdata/nordlocker-backup`;
   sources read-only under `/backup/*` (photos, documents,
   `/mnt/cache/appdata` → `/backup/appdata`,
   `/boot/config` → `/backup/flash`).
   Adjust pool paths to your server.
3. Variables: username/password (masked fields), `PUID=99`, `PGID=100`,
   `TZ` pre-filled `Europe/London` as an example — change it or clear it
   for UTC — plus `BACKUP_SOURCES` / `ARCHIVE_SOURCES` to match your
   mounts. Every variable is in the template with its default.
4. Start it, watch the log for `bridge-ready`, check the healthcheck goes
   green, then run the [TESTING.md](TESTING.md) dummy test before pointing
   it at real shares.
5. Notifications: set `NOTIFY_WEBHOOK_URL` to any webhook receiver, or
   use [examples/unraid-notify-watcher.sh](examples/unraid-notify-watcher.sh)
   as a frequent User Script: it polls `/config/last-*.json`, keeps the
   container scheduler authoritative, alerts on any failure, sends a
   normal notification for archive/check success, and stays silent on
   daily backup success, exactly once per run. The older
   [examples/unraid-notify-wrapper.sh](examples/unraid-notify-wrapper.sh)
   instead drives a backup itself; if you schedule that, set
   `BACKUP_SCHEDULE=none` in the container to avoid double runs.
6. Updating: pull the new image and recreate. `/config` state carries
   over. Keep the previous image tag until a scheduled run verifies.
7. Back up `/config` itself (it is inside appdata, so the weekly archive
   includes it — but that copy is only reachable via NordLocker; keep an
   offline copy of the state files too, encrypted). Restoring `/config`
   onto a fresh container resumes backups without re-login, as long as
   the renew chain is still alive.

| Mount | Container path | Mode | Purpose |
|---|---|---|---|
| appdata/nordlocker-backup | `/config` | rw | State, secrets, assets, logs, staging |
| photos share | `/backup/photos` | ro | Copy source (example) |
| documents share | `/backup/documents` | ro | Copy source (example) |
| cache/appdata | `/backup/appdata` | ro | Archive source (all containers) |
| `/boot/config` | `/backup/flash` | ro | Archive source (contains secrets; not whole `/boot`) |

## How it works

NordLocker's web client embeds **NLCore**, a WASM core that implements
the encrypted journal protocol. This project runs that pinned core
(web 5.11.9 / NLCore 6.2.1) headlessly in Node with browser shims
(Worker → `worker_threads`, OPFS → filesystem, Web Locks → lock dirs),
wraps the session in a localhost **WebDAV bridge**, and lets **stock
rclone's webdav backend** do the backup work. No rclone fork.

- The bridge exposes `PROPFIND/GET/HEAD/PUT/MKCOL/MOVE`; `DELETE` and
  friends always return 405, `MOVE`/`PUT` refuse to overwrite (409),
  except versioning PUTs which move the old node to `/.versions/` first.
  The only delete path is the authenticated prune endpoint, hard-scoped
  to dated sets under configured archive roots.
- rclone uses `vendor = nextcloud` + `nextcloud_chunk_size = 0`
  (chunked uploads need DELETE). That vendor makes rclone send
  `X-OC-Mtime` and read `oc:checksums`; NLCore can set neither mtime nor
  content hash, so the bridge persists source mtime + SHA1 in a sidecar
  (`/config/bridge-meta.json`) at PUT time and serves them back. That is
  what makes re-runs skip unchanged files and `rclone check` verify
  hashes. Files uploaded outside the bridge fall back to node mtime, no
  checksum.
- Downloads are serialised (concurrent core downloads corrupt bytes);
  verify downloads single-stream.
- **Pinned assets:** the 14 Nord web files needed (NLCore glue/WASM, the
  vendor chunk and its transitive imports, two service chunks) are *not* in this repo or image. On
  first run they are downloaded from `cloud.nordlocker.com/assets/…`
  into `/config/web` and verified against
  [assets/MANIFEST.sha256](assets/MANIFEST.sha256); every startup
  re-verifies (canary) and refuses to run on mismatch. If Nord rotates
  the pinned release, downloads will 404/hash-mismatch with a clear
  error; updating the pin is a code change with re-testing, never a
  silent fallback.
- Tokens: access token 24h, renew token 30 days, auto-renewed while the
  container runs. Keep it running (or start it at least weekly) to keep
  the chain alive.

Measured during development: 500×~200KB at transfers 4/8/16 =
122s/75s/63s; 8×50MiB upload 40MiB/s aggregate, download 51MiB/s,
SHA-256 verified. Your mileage will vary.

## Security model

- **Env credentials are visible** via `docker inspect`, in the Unraid
  template config file on flash, and to anyone with Docker access.
  `*_SECRETFILE` variants (secrets in `/config/secrets/…`, mode 600) avoid
  most of that and are the safer option. Interactive `login` avoids
  storing credentials at all, at the cost of manual re-login if the
  renew chain dies.
- **TOTP secret in env defeats MFA separation**: anyone who reads it has
  both factors. Only set it if unattended re-login matters more.
- **`/config` is the crown jewels**: renewable tokens + identity/device
  key material = full vault access as this device. Mode 700/600, back it
  up encrypted, never share it, never commit it (`.gitignore` covers it).
  Device key storage: `sealed` (default) seals it to the identity public
  key but stores the identity private key alongside (needed to unseal),
  so it mainly guards against casual single-file disclosure; `raw`
  (`NL_LOGIN_DEVICE_KEY_MODE=raw`) stores the raw device key and *no*
  identity private key, so a `/config` compromise yields this device
  only, not the identity. Either way, protect `/config`.
- **Bridge is container-internal**: binds 127.0.0.1, token-authenticated,
  no port published. Do not publish it.
- **Deletes disabled** at every layer; prune is opt-in, scoped,
  manifest-logged, soft-delete only.
- Passwords/TOTP are never logged, never in notifications, and redacted
  in the startup config dump. Recovery key never accepted/stored.
- The container starts as root only to fix `/config` ownership for
  `PUID`/`PGID`, then drops privileges. No docker.sock, no privileged
  mode, sources read-only.

## Troubleshooting

- **Healthcheck unhealthy / `waiting-for-login`:** credentials missing or
  wrong, MFA required without TOTP secret, or Cloud password differs.
  Check `docker logs`; fix env and restart, or run interactive `login`.
  Env login is rate-limited after failures (backoff in
  `/config/.login-attempt.json`) — that is deliberate.
- **Token renew chain died (bridge auth failure, exit 3):** container was
  down >30 days or renewal was rejected. With env credentials it
  re-logs-in once (rate-limited) and notifies; otherwise run interactive
  `login` (MFA code needed). Keep the container running at least weekly.
- **401 from bridge:** rclone config/token mismatch — only relevant if
  you drive rclone yourself; the container regenerates
  `/config/rclone.conf` from the bridge token at startup.
- **409 on copy:** destination exists with different content and
  versioning is off, or destination is a directory / under `.versions`.
  Enable versioning or rename the destination in the official client.
- **Chunked-upload errors:** `nextcloud_chunk_size = 0` missing from a
  hand-written rclone config.
- **Canary refusal at startup:** pinned assets corrupt/mismatched, or
  Nord rotated the release. Delete `/config/web` to re-fetch; if it
  still mismatches, the pin needs updating — do not bypass.
- **Sidecar meta loss** (`bridge-meta.json` deleted): mtimes fall back to
  node modTime, checksums disappear; next copy tries to re-upload
  everything and hits 409s (queued for re-check). Back up `/config`.
  Recovery: verify a sample with `rclone check`, then
  `rclone copy --size-only` via a manual rclone run, or re-PUT to a
  fresh prefix.
- **Quota fuller than expected:** soft-deleted prune sets count against
  quota for 30 days; `.versions` accumulates changed-file history and is
  never auto-pruned (clean up manually in the official client).
- **Account warning/lockout signals:** stop the container, do not retry
  logins, check the account via official Web Access.
- **Archive staging fills the pool:** staging needs room for one set
  (compressed). Point `ARCHIVE_STAGING_DIR` at a pool with space, or
  enable `ARCHIVE_EXCLUDE_ARTWORK`.

### Manual state seeding (fallback)

If env/interactive login cannot work (e.g. unsupported MFA method), state
can be seeded from a machine where login already succeeded: stop the
container, copy `nordlocker-token.json`, `identity.json`,
`device-key.json` into `/config` (mode 600, owner `PUID:PGID`), start the
container. Never copy credential files or raw-key rollbacks. This is a
fallback, not the normal path.

## Development / publishing

TypeScript (strict), compiled with `tsc` to `dist/`; zero runtime
dependencies (`typescript`/`@types/node` are devDependencies only, and the
Docker build is multi-stage so the image ships compiled JS with no
`node_modules`).

```bash
npm ci            # devDependencies (typescript, @types/node)
npm run build     # tsc -> dist/
npm test          # build + offline tests (config, cron, prune, versioning, assets, unlock)
npm run check     # tsc --noEmit + shell/python syntax checks
docker build -t vieirai/nordlocker-backup:dev .
docker buildx build --platform linux/amd64,linux/arm64 \
  -t vieirai/nordlocker-backup:latest -t vieirai/nordlocker-backup:v0.1.0 .
# publish (maintainer only, after Unraid testing):
docker buildx build --platform linux/amd64,linux/arm64 \
  -t vieirai/nordlocker-backup:latest -t vieirai/nordlocker-backup:v0.1.0 \
  --push .
```

GitHub Actions builds on PRs/branches and publishes only on `v*` tags
using `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` repo secrets.

## License

MIT — see [LICENSE](LICENSE). The license covers this project's code
only. NordLocker/Nord assets fetched at runtime are Nord's property,
are not redistributed here, and remain under Nord's terms.
