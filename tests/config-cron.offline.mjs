// Offline tests: env config parsing/validation + cron scheduler.
// No network, no secrets: node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import { loadConfig, parseSources, parseExtraArgs, parsePostgresDumps,
  pruneRootsFor, ConfigError } from "../src/config.mjs";
import { parseCron, cronMatches, nextCronRun } from "../src/cron.mjs";

test("defaults: container starts with no env set", () => {
  const c = loadConfig({});
  assert.equal(c.tz, "UTC");
  assert.equal(c.backupSchedule.expr, "30 2 * * *");
  assert.equal(c.archiveSchedule.expr, "30 4 * * 0");
  assert.equal(c.retentionKeep, 1);
  assert.equal(c.pruneEnabled, false);
  assert.equal(c.versioning, true);
  assert.deepEqual(pruneRootsFor(c), []); // retention alone deletes nothing
  assert.ok(c.warnings.some((w) => w.includes("BACKUP_SOURCES")));
});

test("sources parsing", () => {
  assert.deepEqual(
    parseSources("/backup/photos:unraid/photos;/backup/docs:docs"),
    [{ local: "/backup/photos", remote: "unraid/photos", excludes: [] },
     { local: "/backup/docs", remote: "docs", excludes: [] }]);
  assert.deepEqual(
    parseSources(
      "/backup/photos:unraid/photos;" +
      "/backup/immich-upload:unraid/immich-upload|encoded-video/**,thumbs/**"),
    [{ local: "/backup/photos", remote: "unraid/photos", excludes: [] },
     { local: "/backup/immich-upload", remote: "unraid/immich-upload",
       excludes: ["encoded-video/**", "thumbs/**"] }]);
  assert.throws(
    () => parseSources("/backup/a:a|"), ConfigError);
  assert.throws(
    () => parseSources("/backup/a:a|--delete"), ConfigError);
  assert.deepEqual(parseSources(""), []);
  assert.throws(() => parseSources("/etc:etc"), ConfigError); // not /backup
  assert.throws(() => parseSources("relative:remote"), ConfigError);
  assert.throws(() => parseSources("/backup/a:../escape"), ConfigError);
  assert.throws(() => parseSources("/backup/a:.versions/x"), ConfigError);
  assert.throws(() => parseSources("/backup/a:x;/backup/b:x"), ConfigError);
  assert.throws(() => parseSources("no-colon"), ConfigError);
});

test("rclone extra args: delete/sync refused, excludes allowed", () => {
  assert.deepEqual(parseExtraArgs("--exclude 'thumbs/**' --max-size 10G"),
    ["--exclude", "thumbs/**", "--max-size", "10G"]);
  for (const bad of ["--delete-after", "--sync", "--config /tmp/x",
                     "--backup-dir nordlocker:old"]) {
    assert.throws(() => parseExtraArgs(bad), ConfigError, bad);
  }
});

test("prune validation", () => {
  assert.throws(() => loadConfig({ PRUNE_ENABLED: "1" }), ConfigError);
  assert.throws(() => loadConfig({
    PRUNE_ENABLED: "1",
    ARCHIVE_SOURCES: "/backup/appdata:unraid/appdata",
    ARCHIVE_RETENTION_KEEP: "0",
  }), ConfigError);
  const c = loadConfig({
    PRUNE_ENABLED: "1",
    ARCHIVE_SOURCES: "/backup/appdata:unraid/appdata;/backup/flash:unraid/flash",
  });
  assert.deepEqual(pruneRootsFor(c),
    ["/unraid/appdata", "/unraid/flash"]);
  const jailed = loadConfig({
    PRUNE_ENABLED: "1", REMOTE_ROOT: "unraid",
    ARCHIVE_SOURCES: "/backup/appdata:appdata",
  });
  assert.deepEqual(pruneRootsFor(jailed), ["/unraid/appdata"]);
});

test("bad env values fail clearly", () => {
  assert.throws(() => loadConfig({ TZ: "Not/AZone" }), ConfigError);
  assert.throws(() => loadConfig({ BACKUP_SCHEDULE: "99 * * * *" }),
    ConfigError);
  assert.throws(() => loadConfig({ BACKUP_SCHEDULE: "daily" }), ConfigError);
  assert.throws(() => loadConfig({ VERSIONING_ENABLED: "maybe" }),
    ConfigError);
  assert.throws(() => loadConfig({ RCLONE_TRANSFERS: "0" }), ConfigError);
  const off = loadConfig({ BACKUP_SCHEDULE: "none",
                           ARCHIVE_SCHEDULE: "off" });
  assert.equal(off.backupSchedule, null);
  assert.equal(off.archiveSchedule, null);
});

test("postgres dumps parsing (no docker.sock)", () => {
  assert.deepEqual(
    parsePostgresDumps(
      "immich=immich-db:5432:immich:postgres@/config/secrets/pw;" +
      "other=db:5433:app:app"),
    [{ name: "immich", host: "immich-db", port: 5432, database: "immich",
       user: "postgres", passwordFile: "/config/secrets/pw" },
     { name: "other", host: "db", port: 5433, database: "app",
       user: "app", passwordFile: null }]);
  assert.throws(() => parsePostgresDumps("immich=db:5432:immich"),
    ConfigError);
  assert.throws(() => parsePostgresDumps("x=db:notaport:d:u"), ConfigError);
});

test("cron matching + next run (UTC and Europe/London)", () => {
  const daily = parseCron("30 2 * * *");
  assert.equal(cronMatches(daily,
    { minute: 30, hour: 2, day: 1, month: 1, weekday: 3 }), true);
  assert.equal(cronMatches(daily,
    { minute: 31, hour: 2, day: 1, month: 1, weekday: 3 }), false);
  // 2026-01-01 is a Thursday.
  assert.equal(
    nextCronRun(daily, new Date("2026-01-01T00:00:00Z"), "UTC")
      .toISOString(),
    "2026-01-01T02:30:00.000Z");
  assert.equal(
    nextCronRun(daily, new Date("2026-01-01T02:30:00Z"), "UTC")
      .toISOString(),
    "2026-01-02T02:30:00.000Z");
  const sunday = parseCron("30 4 * * 0");
  assert.equal(
    nextCronRun(sunday, new Date("2026-01-01T00:00:00Z"), "UTC")
      .toISOString(),
    "2026-01-04T04:30:00.000Z"); // Sunday
  // London in July is BST (UTC+1): 02:30 local = 01:30 UTC.
  assert.equal(
    nextCronRun(daily, new Date("2026-07-01T00:00:00Z"), "Europe/London")
      .toISOString(),
    "2026-07-01T01:30:00.000Z");
  // DOM/DOW OR semantics: 1st of month OR Monday.
  const either = parseCron("0 0 1 * 1");
  assert.equal(cronMatches(either,
    { minute: 0, hour: 0, day: 15, month: 6, weekday: 1 }), true);
  assert.equal(cronMatches(either,
    { minute: 0, hour: 0, day: 1, month: 6, weekday: 3 }), true);
  assert.equal(cronMatches(either,
    { minute: 0, hour: 0, day: 15, month: 6, weekday: 3 }), false);
  // Steps and ranges.
  const stepped = parseCron("*/15 9-17 * * 1-5");
  assert.deepEqual(stepped.minutes, [0, 15, 30, 45]);
  assert.throws(() => parseCron("61 * * * *"));
  assert.throws(() => parseCron("* * * *"));
});
