# nordlocker-backup — unofficial NordLocker backup container.
# Single image: Node WebDAV bridge + stock rclone + built-in scheduler.
#
# The proprietary Nord web assets (NLCore WASM/glue) are NOT in this image
# and NOT in the repo. On first run they are downloaded from Nord's own CDN
# into the /config volume and verified against assets/MANIFEST.sha256
# (fail-closed). See README "How it works".
#
# Build (multi-arch):
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     -t vieirai/nordlocker-backup:latest .
ARG RCLONE_VERSION=1.69.3
FROM rclone/rclone:${RCLONE_VERSION} AS rclone

# TypeScript build stage: devDependencies (typescript, @types/node) live
# only here; the runtime image ships compiled JS in /app/dist and has no
# node_modules at all (zero runtime dependencies).
FROM node:22-bookworm-slim AS build
WORKDIR /build
COPY package.json package-lock.json tsconfig.json tsconfig.build.json ./
RUN npm ci --no-audit --no-fund
COPY src ./src
COPY client ./client
COPY bridge ./bridge
COPY tools ./tools
RUN npm run build

FROM node:22-bookworm-slim

# python3 + libsodium: identity unlock helper only (tools/unlock-identity.py)
# tar/zstd: dated archive sets. sqlite3/postgresql-client-19: archive DB
# dumps (online SQLite .backup, pg_dump over the network; no docker.sock).
# ca-certificates/tzdata: TLS + TZ schedules.
#
# The Postgres client comes from the PGDG repo, not Debian: bookworm's
# default client is PostgreSQL 15, and pg_dump refuses to dump a server
# newer than itself. Client 19 covers servers up to PG19 and still dumps
# older ones. No Architectures line in pgdg.sources, so apt uses the
# native arch (PGDG publishes bookworm amd64 + arm64).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && install -d /usr/share/postgresql-common/pgdg \
 && curl -fsSL \
      -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc \
      https://www.postgresql.org/media/keys/ACCC4CF8.asc \
 && printf '%s\n' \
      'Types: deb' \
      'URIs: https://apt.postgresql.org/pub/repos/apt' \
      'Suites: bookworm-pgdg' \
      'Components: main' \
      'Signed-By: /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc' \
      > /etc/apt/sources.list.d/pgdg.sources \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      tzdata python3 libsodium23 tar zstd sqlite3 postgresql-client-19 \
 && rm -rf /var/lib/apt/lists/*

COPY --from=rclone /usr/local/bin/rclone /usr/local/bin/rclone

WORKDIR /app
COPY package.json ./
COPY --from=build /build/dist ./dist
COPY tools/unlock-identity.py ./tools/unlock-identity.py
COPY assets/MANIFEST.sha256 ./assets/MANIFEST.sha256
COPY entrypoint.sh /entrypoint.sh
COPY nordlocker-backup /usr/local/bin/nordlocker-backup

RUN groupadd -o -g 1000 nlbackup \
 && useradd -o -u 1000 -g nlbackup -d /config -s /usr/sbin/nologin nlbackup \
 && mkdir -p /config /backup \
 && chown nlbackup:nlbackup /config \
 && chmod +x /entrypoint.sh /usr/local/bin/nordlocker-backup \
 && chmod +x /app/dist/src/supervisor.js \
 && chmod -R a+rX /app

ENV NODE_ENV=production \
    NL_CONFIG_DIR=/config \
    NL_WEB_DIR=/config/web \
    NL_OPFS_ROOT=/config/opfs \
    TZ=UTC

VOLUME ["/config"]
# The bridge binds 127.0.0.1:8787 inside the container only. Do NOT publish
# it: it is an authenticated-but-powerful vault endpoint. No EXPOSE on
# purpose (publishing is still possible with -p, but never needed).

HEALTHCHECK --interval=30s --timeout=10s --start-period=90s --retries=3 \
  CMD ["node", "/app/dist/src/healthcheck.js"]

ENTRYPOINT ["/entrypoint.sh"]
CMD ["serve"]
