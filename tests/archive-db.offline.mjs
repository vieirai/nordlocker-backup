// Offline tests for archive DB discovery: whole-tree traversal, matched
// cap, tar-exclude pruning, Plex quick_check warning, shared-dump-once.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { walkFiles, matchesArchiveExclude, isBenignSqliteQuickCheck,
  includeSharedDumpsForSource } from "../src/archive-db.mjs";

test("walk cap applies to matched DB files, not total files walked", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "nlb-walk-"));
  try {
    // Far more non-matching files than the matched cap, with the DBs in
    // directories that sort after them: a total-files cap would miss them.
    for (let i = 0; i < 250; i++) {
      const dir = path.join(root, `a-${String(i).padStart(3, "0")}`);
      fs.mkdirSync(dir);
      fs.writeFileSync(path.join(dir, "file.txt"), "x");
    }
    fs.mkdirSync(path.join(root, "z-app"));
    fs.writeFileSync(path.join(root, "z-app", "one.db"), "x");
    fs.writeFileSync(path.join(root, "z-app", "two.sqlite3"), "x");
    const found = walkFiles(root, (f) => /\.(db|sqlite3)$/.test(f),
      { cap: 10 });
    assert.equal(found.truncated, false);
    assert.deepEqual(found.files.map((f) => path.basename(f)),
      ["one.db", "two.sqlite3"]);

    const capped = walkFiles(root, (f) => /\.(db|sqlite3)$/.test(f),
      { cap: 1 });
    assert.equal(capped.files.length, 1);
    assert.equal(capped.truncated, true);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("walk skips symlinks and excluded trees", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "nlb-walk-"));
  try {
    fs.mkdirSync(path.join(root, "keep"));
    fs.mkdirSync(path.join(root, "skip-cache"));
    fs.writeFileSync(path.join(root, "keep", "app.db"), "x");
    fs.writeFileSync(path.join(root, "skip-cache", "cache.db"), "x");
    fs.symlinkSync(path.join(root, "keep"), path.join(root, "link"));
    const found = walkFiles(root, (f) => f.endsWith(".db"), {
      skipPath: (full) => matchesArchiveExclude(
        `appdata/${path.relative(root, full)}`,
        ["appdata/skip-cache/*"]),
    });
    assert.deepEqual(found.files.map((f) => path.relative(root, f)),
      [path.join("keep", "app.db")]);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("archive exclude matching: exact, wildcard, basename, subtree", () => {
  const patterns = [
    "appdata/plex_backup/*",
    "appdata/*/logs",
    "appdata/*/logs.db",
    "appdata/plex/Library/Cache/*",
    "*.sock",
    "*/nordlocker-backup/config/staging/*",
  ];
  assert.equal(matchesArchiveExclude("appdata/plex_backup", patterns), true);
  assert.equal(matchesArchiveExclude("appdata/plex_backup/x.db", patterns),
    true);
  assert.equal(matchesArchiveExclude("appdata/sonarr/logs", patterns), true);
  assert.equal(matchesArchiveExclude("appdata/sonarr/logs.db", patterns),
    true);
  assert.equal(matchesArchiveExclude(
    "appdata/plex/Library/Cache", patterns), true);
  assert.equal(matchesArchiveExclude("appdata/app/run.sock", patterns), true);
  assert.equal(matchesArchiveExclude(
    "appdata/nordlocker-backup/config/staging", patterns), true);
  assert.equal(matchesArchiveExclude("appdata/sonarr/config.db", patterns),
    false);
  assert.equal(matchesArchiveExclude("appdata/plex/Library/Media", patterns),
    false);
});

test("Plex collating tokenizer quick_check is benign, corruption is not", () => {
  assert.equal(isBenignSqliteQuickCheck(
    "Parse error in 2nd command line argument: unknown tokenizer: collating"),
    true);
  assert.equal(isBenignSqliteQuickCheck(
    "Error: unknown collation sequence: ICU"), true);
  assert.equal(isBenignSqliteQuickCheck(
    "*** in database main ***\nPage 42 is never used"), false);
  assert.equal(isBenignSqliteQuickCheck("ok"), false);
});

test("shared Postgres/hook dumps attach to first archive source only", () => {
  assert.equal(includeSharedDumpsForSource(0), true);
  assert.equal(includeSharedDumpsForSource(1), false);
  assert.equal(includeSharedDumpsForSource(2), false);
});
