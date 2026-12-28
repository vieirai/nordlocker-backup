// Offline unit tests for scoped prune + PUT versioning logic.
// Mocked core only — NO live vault calls, no secrets, safe to run anytime:
//   node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import { NLClient } from "../client/lib/nlclient.mjs";
import { PruneScopeError, assertPruneScope, datedSetPath,
  isValidDateName, selectPruneSets, validateTestRoot } from "../client/lib/prune.mjs";
import { classifyExistingPut, isUnderVersions, pickVersionPath,
  versionPathFor } from "../bridge/versioning.mjs";

const ROOTS = ["/backups/appdata", "/backups/flash"];

// --- scope guard -----------------------------------------------------------
test("scope guard accepts dated appdata/flash sets and paths inside them", () => {
  for (const p of ["/backups/appdata/2026-12-20",
                   "/backups/appdata/2026-12-20/chunk-001.tar.zst",
                   "/backups/flash/2026-01-01/config.tar",
                   "/backups/appdata/2024-02-29/x"]) { // leap day is real
    assert.equal(assertPruneScope(p, { roots: ROOTS }).path, p);
  }
  assert.deepEqual(
    (({ kind, date }) => ({ kind, date }))(
      assertPruneScope("/backups/flash/2026-12-20/a", { roots: ROOTS })),
    { kind: "flash", date: "2026-12-20" });
});

test("scope guard rejects everything outside dated appdata/flash", () => {
  const bad = [
    "/backups/photos/2026-12-20/x.jpg",   // photos tree
    "/backups/photos/x.jpg",
    "/backups/appdata",                   // no date
    "/backups/appdata/latest/x",          // non-date set name
    "/backups/appdata/2026-13-01/x",      // month 13
    "/backups/appdata/2026-02-30/x",      // not a calendar date
    "/backups/appdata/2026-12-20/../../photos/x", // traversal
    "/backups/appdata/../photos",
    "/backups/appdata/./2026-12-20",
    "//backups/appdata/2026-12-20",       // empty segment
    "/backups//appdata/2026-12-20",
    "unraid/appdata/2026-12-20",         // relative
    "/unraid\\appdata\\2026-12-20",      // backslashes
    "/.versions/2026-12-20/backups/photos/x.jpg",
    "/nordlocker-backup-test/prune-test/backups/appdata/2026-12-20", // no testRoot
    "/backups/appdata2/2026-12-20",
    "/backups/appdata/2026-12-20x",
    "",
  ];
  for (const p of bad) {
    assert.throws(() => assertPruneScope(p, { roots: ROOTS }), PruneScopeError, p);
  }
});

test("test mode shifts scope under /nordlocker-backup-test only", () => {
  const testRoot = "/nordlocker-backup-test/prune-test";
  assert.equal(
    assertPruneScope(`${testRoot}/backups/appdata/2026-12-13/x`,
      { roots: ROOTS, testRoot }).kind, "appdata");
  // Production path is NOT in scope while test mode is on, and vice versa.
  assert.throws(() => assertPruneScope("/backups/appdata/2026-12-13/x",
    { roots: ROOTS, testRoot }), PruneScopeError);
  assert.throws(() => assertPruneScope(
    "/nordlocker-backup-test/other/backups/appdata/2026-12-13/x", { roots: ROOTS, testRoot }),
    PruneScopeError);
  assert.equal(datedSetPath("/backups/flash", "2026-12-20", { testRoot }),
    `${testRoot}/backups/flash/2026-12-20`);
});

test("validateTestRoot fails closed", () => {
  assert.equal(validateTestRoot(null), null);
  assert.equal(validateTestRoot("/nordlocker-backup-test/a/b"),
    "/nordlocker-backup-test/a/b");
  for (const bad of ["/backups", "/nordlocker-backup-test", "/nordlocker-backup-test/..",
                     "/nordlocker-backup-test/../unraid", "nordlocker-backup-test/x",
                     "/nordlocker-backup-test/x y"]) {
    assert.throws(() => validateTestRoot(bad), PruneScopeError, bad);
  }
});

test("isValidDateName", () => {
  assert.equal(isValidDateName("2026-12-20"), true);
  assert.equal(isValidDateName("2026-2-3"), false);
  assert.equal(isValidDateName("2026-12-20-backup"), false);
  assert.equal(isValidDateName("latest"), false);
});

// --- prune selection -------------------------------------------------------
const set = (kind, date, isDir = true) =>
  ({ root: `/backups/${kind}`, date, isDir,
     path: `/backups/${kind}/${date}` });

test("selection keeps latest per kind, prunes older only", () => {
  const sets = [set("appdata", "2026-12-06"), set("appdata", "2026-12-20"),
                set("appdata", "2026-12-13"), set("flash", "2026-12-13"),
                set("flash", "2026-12-20")];
  const { keep, prune, ignored } = selectPruneSets(sets, { keepLatest: 1, roots: ROOTS });
  assert.deepEqual(keep.map((s) => s.path).sort(),
    ["/backups/appdata/2026-12-20", "/backups/flash/2026-12-20"]);
  assert.deepEqual(prune.map((s) => s.path).sort(),
    ["/backups/appdata/2026-12-06", "/backups/appdata/2026-12-13",
     "/backups/flash/2026-12-13"]);
  assert.equal(ignored.length, 0);
});

test("selection keepLatest=2, single set never pruned, junk ignored", () => {
  const sets = [set("appdata", "2026-12-06"), set("appdata", "2026-12-20"),
                set("appdata", "2026-12-13"), set("flash", "2026-12-20"),
                set("appdata", "latest"), set("appdata", "2026-12-27", false),
                set("photos", "2026-12-20")];
  const { keep, prune, ignored } = selectPruneSets(sets, { keepLatest: 2, roots: ROOTS });
  assert.deepEqual(prune.map((s) => s.path), ["/backups/appdata/2026-12-06"]);
  assert.equal(keep.length, 3);
  assert.deepEqual(ignored.map((s) => s.path).sort(),
    ["/backups/appdata/2026-12-27", "/backups/appdata/latest",
     "/backups/photos/2026-12-20"]);
});

test("selection refuses keepLatest < 1", () => {
  for (const n of [0, -1, 1.5, "1", 53]) {
    assert.throws(() => selectPruneSets([], { keepLatest: n }),
      PruneScopeError, String(n));
  }
});

// --- NLClient soft delete against a mocked core ----------------------------
let seq = 0;
function fakeNode(name, isDir, size = 0) {
  seq++;
  return { name, nodeType: isDir ? 1 : 0, size, modTime: 0,
           nodeId: { low: BigInt(seq), high: 0n },
           reference: { journalId: "J", sequence: seq }, mountedRoot: null };
}
function fakeClient({ failOnDeleteCall = -1 } = {}) {
  const root = { low: 0n, high: 0n };
  const children = new Map(); // parent nodeId object -> [raw nodes]
  const add = (parent, node, kids = []) => {
    if (!children.has(parent)) children.set(parent, []);
    children.get(parent).push(node);
    if (kids.length) children.set(node.nodeId, kids);
    return node;
  };
  const unraid = add(root, fakeNode("backups", true));
  const appdata = add(unraid.nodeId, fakeNode("appdata", true));
  const old = add(appdata.nodeId, fakeNode("2026-12-13", true), [
    fakeNode("a.tar", false, 100),
    fakeNode("sub", true),
    fakeNode("c.tar", false, 10),
  ]);
  const sub = children.get(old.nodeId).find((n) => n.name === "sub");
  children.set(sub.nodeId, [fakeNode("b.tar", false, 50)]);
  add(appdata.nodeId, fakeNode("2026-12-20", true),
    [fakeNode("new.tar", false, 200)]);
  const photos = add(unraid.nodeId, fakeNode("photos", true),
    [fakeNode("keep.jpg", false, 999)]);

  const deleteCalls = [];
  const core = {
    DeletionType: { SOFT: 0, HARD: 1 },
    Journal: {
      forceRefreshLocalState: async () => ({ value: null }),
      listNodes: async (journalId, parentId) =>
        ({ value: children.get(parentId) || [] }),
      deleteNode: (reference, type) => ({
        result: async () => {
          deleteCalls.push({ reference, type });
          if (deleteCalls.length === failOnDeleteCall) {
            return { error: { code: 7, message: "mock delete failure" } };
          }
          return { value: null };
        },
      }),
      listSoftDeletedNodes: async () => ({ value: [{
        node: { name: "2026-12-06", nodeType: 1, size: 0,
                nodeId: { low: 42n, high: 0n } },
        deletedAt: 1000, expiresAt: 1000 + 30 * 86400000 }] }),
      softDeletedNodesStorageSize: async () => ({ value: 12345 }),
    },
  };
  const client = new NLClient(core, root, null,
    { expires_at: "2999-01-01", renew_expires_at: "2999-01-01" });
  return { client, deleteCalls };
}

test("softDeleteNode dry-run plans deepest-first, deletes nothing", async () => {
  const { client, deleteCalls } = fakeClient();
  const r = await client.softDeleteNode("/backups/appdata/2026-12-13",
    { dryRun: true, roots: ROOTS });
  assert.equal(deleteCalls.length, 0);
  assert.equal(r.deletedCount, 0);
  assert.equal(r.fileCount, 3);
  assert.equal(r.dirCount, 2);
  assert.equal(r.totalBytes, 160);
  const paths = r.entries.map((e) => e.path);
  assert.equal(paths.at(-1), "/backups/appdata/2026-12-13"); // root last
  assert.ok(paths.indexOf("/backups/appdata/2026-12-13/sub/b.tar") <
            paths.indexOf("/backups/appdata/2026-12-13/sub")); // child first
});

test("softDeleteNode deletes every node SOFT, deepest first", async () => {
  const { client, deleteCalls } = fakeClient();
  const r = await client.softDeleteNode("/backups/appdata/2026-12-13", { roots: ROOTS });
  assert.equal(r.deletedCount, 5);
  assert.equal(deleteCalls.length, 5);
  assert.ok(deleteCalls.every((c) => c.type === 0)); // SOFT, never HARD
});

test("softDeleteNode scope guard fires before any core delete", async () => {
  const { client, deleteCalls } = fakeClient();
  await assert.rejects(client.softDeleteNode("/backups/photos/keep.jpg", { roots: ROOTS }),
    PruneScopeError);
  await assert.rejects(client.softDeleteNode("/backups/appdata", { roots: ROOTS }),
    PruneScopeError);
  await assert.rejects(
    client.softDeleteNode("/backups/appdata/2026-12-13/../../photos", { roots: ROOTS }),
    PruneScopeError);
  assert.equal(deleteCalls.length, 0);
});

test("softDeleteNode stops at first failure, reports progress", async () => {
  const { client, deleteCalls } = fakeClient({ failOnDeleteCall: 2 });
  await assert.rejects(client.softDeleteNode("/backups/appdata/2026-12-13", { roots: ROOTS }),
    (e) => e.deletedSoFar === 1 && !!e.failedPath);
  assert.equal(deleteCalls.length, 2);
});

test("softDeleteNode maxNodes guard refuses oversized tree", async () => {
  const { client, deleteCalls } = fakeClient();
  await assert.rejects(
    client.softDeleteNode("/backups/appdata/2026-12-13", { roots: ROOTS, maxNodes: 2 }),
    PruneScopeError);
  assert.equal(deleteCalls.length, 0);
});

test("listSoftDeleted / trashSize mapping", async () => {
  const { client } = fakeClient();
  const trash = await client.listSoftDeleted();
  assert.equal(trash.length, 1);
  assert.equal(trash[0].name, "2026-12-06");
  assert.equal(trash[0].isDir, true);
  assert.equal(trash[0].expiresAt - trash[0].deletedAt, 30 * 86400000);
  assert.equal(await client.trashSize(), 12345);
});

// --- versioning ------------------------------------------------------------
test("versionPathFor production and jailed roots", () => {
  assert.equal(
    versionPathFor("/photos/a/b.jpg", { root: "/", date: "2026-12-20" }),
    "/.versions/2026-12-20/photos/a/b.jpg");
  assert.equal(
    versionPathFor("/backups/dummy/x.txt",
      { root: "/backups", date: "2026-12-20" }),
    "/backups/.versions/2026-12-20/dummy/x.txt");
  assert.equal(isUnderVersions("/.versions/2026-12-20/x", { root: "/" }), true);
  assert.equal(isUnderVersions("/photos/x", { root: "/" }), false);
  assert.equal(isUnderVersions("/backups/.versions/x",
    { root: "/backups" }), true);
});

test("pickVersionPath collision suffixes", async () => {
  const taken = new Set(["/.versions/2026-12-20/photos/b.jpg",
                         "/.versions/2026-12-20/photos/b.jpg-v2"]);
  const p = await pickVersionPath("/photos/b.jpg",
    { root: "/", date: "2026-12-20", exists: async (x) => taken.has(x) });
  assert.equal(p, "/.versions/2026-12-20/photos/b.jpg-v3");
});

test("classifyExistingPut decision table", () => {
  const base = { existingIsDir: false, existingSize: 100 };
  assert.equal(classifyExistingPut({ ...base, existingIsDir: true,
    contentLength: 5 }), "conflict");
  assert.equal(classifyExistingPut({ ...base, contentLength: 5,
    underVersions: true }), "conflict");
  // Size differs: changed, no body read needed.
  assert.equal(classifyExistingPut({ ...base, contentLength: 101 }),
    "changed");
  // Same size, hash unknown yet: spool first.
  assert.equal(classifyExistingPut({ ...base, contentLength: 100,
    metaSha1: "abc" }), "need-hash");
  assert.equal(classifyExistingPut({ ...base, contentLength: null }),
    "need-hash");
  // Same size + same hash: identical no-op.
  assert.equal(classifyExistingPut({ ...base, contentLength: 100,
    metaSha1: "abc", bodySha1: "abc" }), "identical");
  // Same size, different hash: changed.
  assert.equal(classifyExistingPut({ ...base, contentLength: 100,
    metaSha1: "abc", bodySha1: "def" }), "changed");
  // Same size, no sidecar hash: cannot prove identical -> changed
  // (old node preserved under .versions).
  assert.equal(classifyExistingPut({ ...base, contentLength: 100,
    metaSha1: null, bodySha1: "abc" }), "changed");
  // Chunked body spooled: caller passes spooled size as contentLength.
  assert.equal(classifyExistingPut({ ...base, contentLength: 99,
    metaSha1: "abc", bodySha1: "abc" }), "changed");
});
