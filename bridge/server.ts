// NordLocker WebDAV bridge: long-lived Node process wrapping one NLCore
// session, exposing the vault over WebDAV so stock rclone's webdav backend
// provides the rclone support. Copy semantics: MOVE refuses to overwrite
// (409), DELETE is always 405. PUT overwrites only via opt-in versioning
// (existing node moved to /.versions/<date>/... first). The ONLY delete
// path is the authenticated admin prune endpoint, hard-scoped to dated
// archive sets under configured prune roots beyond the latest retained,
// soft-delete only, manifest-logged.
//
// Env:
//   NL_BRIDGE_HOST        bind host (default 127.0.0.1)
//   NL_BRIDGE_PORT        bind port (default 8787)
//   NL_BRIDGE_ROOT        vault subpath to expose as / (default /)
//   NL_BRIDGE_TOKEN       optional basic-auth password (any username)
//   NL_BRIDGE_TOKEN_FILE  file containing the token (alternative)
//   NL_BRIDGE_MAX_CONCURRENT  max concurrent transfers (default 8)
//   NL_BRIDGE_REFRESH_MS  min interval between journal refreshes (default 5000)
//   NL_BRIDGE_CACHE_MS    directory listing cache TTL (default 3000)
//   NL_BRIDGE_META_FILE   sidecar mtime/sha1 store (default alongside config)
//   NL_BRIDGE_VERSIONING  "1" enables changed-file PUT versioning (default off)
//   NL_BRIDGE_MANIFEST_DIR  prune manifest dir (default: meta file's dir)
//   NL_PRUNE_ROOTS        comma-separated vault paths whose dated child
//                         sets may be pruned (default empty = prune disabled)
//   NL_PRUNE_TEST_ROOT    explicit dummy-test scope shift, must be
//                         /nordlocker-backup-test/<name> (default unset)
// Plus NL_HOME / NL_CONFIG_DIR etc. understood by the client library.
import * as http from "node:http";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createHash, timingSafeEqual, type Hash } from "node:crypto";
import { NLClient, NLError, type CoreUuid, type JournalId, type NodeInfo,
  type SoftDeleteSummary, type UploadResult }
  from "../client/lib/nlclient.js";
import { PruneScopeError, datedSetsParent, effectivePruneRoots,
  normalizePruneRoots, selectPruneSets, validateTestRoot,
  type DatedSet } from "../client/lib/prune.js";
import { classifyExistingPut, isUnderVersions, pickVersionPath,
  versionDateStamp } from "./versioning.js";

const HOST = process.env.NL_BRIDGE_HOST || "127.0.0.1";
const PORT = Number(process.env.NL_BRIDGE_PORT || 8787);
const ROOT = "/" + (process.env.NL_BRIDGE_ROOT || "").split("/").filter(Boolean).join("/");
const MAX_CONCURRENT = Number(process.env.NL_BRIDGE_MAX_CONCURRENT || 8);
const REFRESH_MS = Number(process.env.NL_BRIDGE_REFRESH_MS || 5000);
const CACHE_MS = Number(process.env.NL_BRIDGE_CACHE_MS || 3000);
const META_FILE = process.env.NL_BRIDGE_META_FILE || path.join(
  process.env.NL_CONFIG_DIR || path.join(os.homedir(), ".config", "nordlocker-backup"),
  "bridge-meta.json");
let AUTH_TOKEN = process.env.NL_BRIDGE_TOKEN || null;
if (!AUTH_TOKEN && process.env.NL_BRIDGE_TOKEN_FILE) {
  AUTH_TOKEN = fs.readFileSync(process.env.NL_BRIDGE_TOKEN_FILE, "utf8").trim();
}
// Changed-file PUT versioning (supervisor sets this from VERSIONING).
const VERSIONING = process.env.NL_BRIDGE_VERSIONING === "1";
// Scoped prune roots: only dated sets directly under these vault paths may
// ever be soft-deleted. Empty (default) disables prune entirely.
// Prune test mode shifts the roots under /nordlocker-backup-test/<name>;
// validated fail-closed at startup and logged loudly.
const PRUNE_ROOTS = normalizePruneRoots(process.env.NL_PRUNE_ROOTS || "");
const PRUNE_TEST_ROOT = validateTestRoot(process.env.NL_PRUNE_TEST_ROOT || null);
const MANIFEST_DIR = process.env.NL_BRIDGE_MANIFEST_DIR || path.dirname(META_FILE);

const log = (obj: Record<string, unknown>) =>
  console.log(JSON.stringify({ ts: new Date().toISOString(), ...obj }));
const xmlEsc = (s: unknown) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
  .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const hrefFor = (p: string, isDir: boolean) =>
  p.split("/").map(encodeURIComponent).join("/") + (isDir && !p.endsWith("/") ? "/" : "");
// Catch variables are unknown; these preserve the original untyped
// property-access semantics (including throwing on null/undefined).
const errMessage = (e: unknown): unknown =>
  e && (e as { message?: unknown }).message || e;
const errExitCode = (e: unknown): unknown =>
  (e as { exitCode?: unknown }).exitCode;

// --- sidecar metadata (source mtime + sha1 captured at PUT time) ---------
// NLCore does not let us set node modTime, and exposes no content hash.
// rclone's nextcloud vendor sends X-OC-Mtime on PUT and reads oc:checksums
// on PROPFIND, so we persist both here. Files uploaded outside the bridge
// fall back to node modTime and no checksum.
interface MetaEntry {
  mtimeMs?: number;
  sha1?: string | null;
  size?: number;
}
let meta: Record<string, MetaEntry> = {};
try {
  meta = JSON.parse(fs.readFileSync(META_FILE, "utf8")) as Record<string, MetaEntry>;
} catch {}
let metaDirty = false;
let metaTimer: ReturnType<typeof setTimeout> | null = null;
function saveMeta(): void {
  metaDirty = true;
  if (metaTimer) return;
  metaTimer = setTimeout(() => {
    metaTimer = null;
    if (!metaDirty) return;
    metaDirty = false;
    try {
      fs.mkdirSync(path.dirname(META_FILE), { recursive: true });
      const tmp = META_FILE + ".tmp";
      fs.writeFileSync(tmp, JSON.stringify(meta), { mode: 0o600 });
      fs.renameSync(tmp, META_FILE);
    } catch (e) { log({ event: "meta-save-error", error: String((e as Error).message).slice(0, 200) }); }
  }, 500);
}

// --- concurrency semaphore ------------------------------------------------
let active = 0; const waiters: Array<() => void> = [];
async function acquire(): Promise<void> {
  if (active < MAX_CONCURRENT) { active++; return; }
  await new Promise<void>((r) => { waiters.push(() => r()); });
  active++;
}
function release(): void {
  active--;
  const w = waiters.shift();
  if (w) w();
}

// --- vault access with listing cache --------------------------------------
let client!: NLClient; // assigned at startup, before the server listens
let lastRefresh = 0;
let refreshing: Promise<void> | null = null;
interface ListCacheEntry {
  ts: number;
  journalId: JournalId;
  parentId: CoreUuid;
  children: NodeInfo[];
}
const listCache = new Map<string, ListCacheEntry>();
const inflightPuts = new Set<string>();
// Per-path mutex: rclone creates parent dirs concurrently from several
// transfers; concurrent addNode for the same dir makes the core fail with
// task-overwritten / duplicated-entry errors. Serialize MKCOL/MOVE per path.
const pathLocks = new Map<string, Promise<void>>();
async function withPathLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const prev = pathLocks.get(key) || Promise.resolve();
  let releaseLock!: () => void;
  const cur = new Promise<void>((r) => { releaseLock = () => r(); });
  pathLocks.set(key, prev.then(() => cur));
  await prev;
  try { return await fn(); }
  finally {
    releaseLock();
    if (pathLocks.get(key) === cur) pathLocks.delete(key);
  }
}

async function ensureFresh(force: boolean = false): Promise<void> {
  if (!force && Date.now() - lastRefresh < REFRESH_MS) return;
  if (refreshing) return refreshing;
  refreshing = (async () => {
    await client.refresh();
    lastRefresh = Date.now();
    listCache.clear();
  })();
  try { await refreshing; } finally { refreshing = null; }
}

// Resolve vault path -> {node|null, journalId, parentId, parentPath, name}
// using cached listings where possible. Throws NLError(4) if a parent
// component is missing.
interface ResolvedVaultPath {
  node: NodeInfo | null;
  journalId: JournalId;
  parentId: CoreUuid;
  parentPath: string;
  name: string;
}
async function resolve(vaultPath: string): Promise<ResolvedVaultPath> {
  const parts = vaultPath.split("/").filter(Boolean);
  let journalId: JournalId = client.userRoot, parentId: CoreUuid = client.userRoot;
  let node: NodeInfo | null = null, cur = "";
  for (let i = 0; i < parts.length; i++) {
    const listing = await listDir(cur || "/", journalId, parentId);
    node = listing.children.find((n) => n.name === parts[i]) || null;
    if (!node) {
      if (i === parts.length - 1) {
        return { node: null, journalId, parentId,
                 parentPath: cur || "/", name: parts[i] };
      }
      throw new NLError(`not found: ${vaultPath}`, 4);
    }
    cur += "/" + parts[i];
    if (i < parts.length - 1) {
      if (!node.isDir) throw new NLError(`not a directory: ${cur}`, 4);
      journalId = node.journalId || journalId;
      parentId = node.nodeId;
    }
  }
  return { node, journalId, parentId,
           parentPath: "/" + parts.slice(0, -1).join("/"),
           name: parts.at(-1) || "" };
}

async function listDir(vaultPath: string, journalId: JournalId,
                       parentId: CoreUuid): Promise<ListCacheEntry> {
  const hit = listCache.get(vaultPath);
  if (hit && Date.now() - hit.ts < CACHE_MS) return hit;
  const children = await client.listNodes(journalId, parentId);
  const entry = { ts: Date.now(), journalId, parentId, children };
  listCache.set(vaultPath, entry);
  return entry;
}

function invalidate(vaultPath: string): void { listCache.delete(vaultPath); }

const parentOf = (vaultPath: string) =>
  "/" + vaultPath.split("/").filter(Boolean).slice(0, -1).join("/");

// mkdir -p for a vault directory path (used for .versions parents).
// Each component created under its own path lock, shallow to deep.
async function ensureDir(vaultDir: string): Promise<void> {
  const parts = vaultDir.split("/").filter(Boolean);
  let cur = "";
  for (const part of parts) {
    cur += "/" + part;
    const dirPath = cur;
    await withPathLock("mkcol:" + dirPath, async () => {
      let resolved: ResolvedVaultPath;
      try { resolved = await resolve(dirPath); }
      catch (e) {
        if (errExitCode(e) === 4) {
          throw new NLError(`ensureDir: parent missing for ${dirPath}`, 4);
        }
        throw e;
      }
      if (resolved.node) {
        if (!resolved.node.isDir) {
          throw new NLError(`ensureDir: file exists at ${dirPath}`, 5);
        }
        return;
      }
      const node = await client.mkdirIn(resolved.journalId,
        resolved.parentId, resolved.name, { refreshAfter: false });
      const parentCache = listCache.get(resolved.parentPath);
      if (parentCache) parentCache.children.push(node);
      else invalidate(resolved.parentPath);
    });
  }
}

// Move an existing file node aside into .versions before a versioning PUT
// replaces it. Updates sidecar meta to follow the node. If the subsequent
// upload fails, the old content survives here and a retry PUT (destination
// now absent) succeeds — no data loss either way.
async function moveExistingToVersions(vaultPath: string,
                                      node: NodeInfo): Promise<string> {
  const date = versionDateStamp();
  const dest = await pickVersionPath(vaultPath, {
    root: ROOT, date,
    exists: async (p) => {
      try { return !!(await resolve(p)).node; }
      catch (e) { if (errExitCode(e) === 4) return false; throw e; }
    },
  });
  await ensureDir(parentOf(dest));
  const dst = await resolve(dest);
  if (dst.node) throw new NLError(`version destination appeared: ${dest}`, 5);
  await withPathLock("move:" + dest, () =>
    client.moveNode(node, dst.journalId, dst.parentId, dst.name,
      { refreshAfter: false }));
  if (meta[vaultPath]) {
    meta[dest] = meta[vaultPath];
    delete meta[vaultPath];
    saveMeta();
  }
  invalidate(parentOf(vaultPath));
  invalidate(parentOf(dest));
  log({ event: "versioned", path: vaultPath, versionPath: dest,
        size: node.size });
  return dest;
}

function nodeMtimeMs(vaultPath: string, node: NodeInfo): number {
  const m = meta[vaultPath];
  if (m && m.mtimeMs) return m.mtimeMs;
  return node.modTime || 0;
}
function etagFor(vaultPath: string, node: NodeInfo): string {
  const m = meta[vaultPath];
  const basis = m && m.sha1 ? m.sha1 : `${node.nodeIdStr}-${node.size}-${node.modTime}`;
  return `"${basis}"`;
}

interface PropfindEntry {
  href: string;
  node: NodeInfo | null; // null = root dir
  vaultPath: string;
}
function propfindXml(entries: PropfindEntry[]): string {
  const body = entries.map(({ href, node, vaultPath }) => {
    const isDir = !node || node.isDir;
    const mtime = node ? nodeMtimeMs(vaultPath, node) : Date.now();
    const m = meta[vaultPath];
    return `<D:response><D:href>${xmlEsc(href)}</D:href><D:propstat><D:prop>` +
      `<D:displayname>${xmlEsc(vaultPath.split("/").filter(Boolean).at(-1) || "")}</D:displayname>` +
      `<D:resourcetype>${isDir ? "<D:collection/>" : ""}</D:resourcetype>` +
      (node && !node.isDir ? `<D:getcontentlength>${node.size}</D:getcontentlength>` : "") +
      `<D:getlastmodified>${new Date(mtime).toUTCString()}</D:getlastmodified>` +
      (node ? `<D:getetag>${xmlEsc(etagFor(vaultPath, node))}</D:getetag>` : "") +
      (m && m.sha1 && !isDir
        ? `<oc:checksums><oc:checksum>SHA1:${m.sha1}</oc:checksum></oc:checksums>` : "") +
      `</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`;
  }).join("");
  return `<?xml version="1.0" encoding="utf-8"?>` +
    `<D:multistatus xmlns:D="DAV:" xmlns:oc="http://owncloud.org/ns">${body}</D:multistatus>`;
}

// --- PUT body streaming ----------------------------------------------------
// Queue of chunks from the HTTP request; fill() drains exactly what the
// core reader asks for, with backpressure on the socket.
class BodyQueue {
  chunks: Buffer[] = [];
  buffered = 0;
  ended = false;
  error: Error | null = null;
  waiter: (() => void) | null = null;
  req: http.IncomingMessage;
  constructor(req: http.IncomingMessage) {
    this.req = req;
    req.on("data", (c: Buffer) => {
      this.chunks.push(c); this.buffered += c.length;
      if (this.buffered > 16 * 1024 * 1024) req.pause();
      this.wake();
    });
    req.on("end", () => { this.ended = true; this.wake(); });
    req.on("error", (e) => { this.error = e; this.ended = true; this.wake(); });
    req.on("aborted", () => {
      this.error = new Error("request aborted"); this.ended = true; this.wake();
    });
  }
  wake(): void { if (this.waiter) { const w = this.waiter; this.waiter = null; w(); } }
  async readInto(buf: Uint8Array, want: number, hash: Hash): Promise<number> {
    let filled = 0;
    while (filled < want) {
      if (this.chunks.length === 0) {
        if (this.error) throw this.error;
        if (this.ended) break;
        await new Promise<void>((r) => { this.waiter = () => r(); });
        continue;
      }
      const c = this.chunks[0];
      const take = Math.min(c.length, want - filled);
      c.copy(buf, filled, 0, take);
      hash.update(c.subarray(0, take));
      filled += take;
      this.buffered -= take;
      if (take === c.length) this.chunks.shift();
      else this.chunks[0] = c.subarray(take);
      if (this.buffered < 4 * 1024 * 1024) this.req.resume();
    }
    return filled;
  }
}

interface SpooledBody {
  tmp: string;
  size: number;
}
async function spoolBody(req: http.IncomingMessage, hash: Hash): Promise<SpooledBody> {
  const tmp = path.join(os.tmpdir(), `nl-bridge-put-${process.pid}-${Date.now()}.tmp`);
  const fd = fs.openSync(tmp, "w", 0o600);
  let size = 0;
  try {
    for await (const c of req) {
      const chunk: Buffer = c;
      fs.writeSync(fd, chunk); hash.update(chunk); size += chunk.length;
    }
  } finally { fs.closeSync(fd); }
  return { tmp, size };
}

// --- HTTP handling ----------------------------------------------------------
function send(res: http.ServerResponse, status: number,
              body: string | Buffer = "",
              headers: http.OutgoingHttpHeaders = {}): number {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  res.writeHead(status, { "Content-Length": buf.length, ...headers });
  res.end(buf);
  return buf.length;
}

function checkAuth(req: http.IncomingMessage): boolean {
  if (!AUTH_TOKEN) return true;
  const h = req.headers.authorization || "";
  let presented = null;
  if (h.startsWith("Basic ")) {
    const decoded = Buffer.from(h.slice(6), "base64").toString("utf8");
    presented = decoded.slice(decoded.indexOf(":") + 1);
  } else if (h.startsWith("Bearer ")) presented = h.slice(7);
  if (presented == null) return false;
  const a = Buffer.from(presented), b = Buffer.from(AUTH_TOKEN);
  return a.length === b.length && timingSafeEqual(a, b);
}

const toVaultPath = (urlPath: string) => {
  const rel = urlPath.split("/").filter(Boolean);
  const rootParts = ROOT.split("/").filter(Boolean);
  return "/" + [...rootParts, ...rel].join("/");
};
// rclone's nextcloud vendor requires the URL to end /dav/files/USERNAME;
// strip that prefix (and re-add it to hrefs) so vendor=nextcloud works,
// which is what makes rclone send X-OC-Mtime and read oc:checksums.
function stripDavPrefix(p: string): { path: string; prefix: string } {
  const m = p.match(/^\/dav\/files\/[^/]+(\/.*)?$/);
  if (!m) return { path: p, prefix: "" };
  return { path: m[1] || "/", prefix: p.slice(0, p.length - (m[1] || "").length) };
}

// --- scoped prune admin endpoint -------------------------------------------
// POST /__prune-dated-sets  {keepLatest: 1, dryRun: true, roots?: [...]}
// Same auth + bind as the rest of the bridge. dryRun defaults TRUE; a real
// prune requires dryRun:false explicitly AND a configured auth token.
// Soft-deletes dated sets beyond the latest per kind; a manifest is written
// (fsynced, mode 600) to MANIFEST_DIR before any delete, then updated with
// the outcome. DELETE WebDAV stays 405; this is the only delete path.
let pruneInProgress = false;

interface PruneRequestBody {
  keepLatest?: unknown;
  dryRun?: unknown;
  roots?: unknown;
}
interface PruneResultEntry {
  path: string;
  deletedCount?: number;
  fileCount?: number;
  totalBytes?: number;
  error?: string;
  deletedSoFar?: unknown;
}
interface PruneManifest {
  ts: string;
  dryRun: boolean;
  keepLatest: unknown;
  roots: string[];
  testMode: boolean;
  testRoot: string | null;
  parents: Record<string, { path: string; missing: boolean }>;
  keep: string[];
  ignored: string[];
  prune: SoftDeleteSummary[];
  trashBefore: { count: number; size: number };
  outcome: unknown;
}
function writeManifest(manifestPath: string, manifest: PruneManifest): void {
  fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
  const fd = fs.openSync(manifestPath, "w", 0o600);
  try {
    fs.writeSync(fd, JSON.stringify(manifest, null, 2));
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  fs.chmodSync(manifestPath, 0o600);
}

async function handlePrune(req: http.IncomingMessage,
                           res: http.ServerResponse) {
  const chunks: Buffer[] = [];
  let bodyBytes = 0;
  for await (const c of req) {
    const chunk: Buffer = c;
    bodyBytes += chunk.length;
    if (bodyBytes > 65536) return send(res, 413, "body too large");
    chunks.push(chunk);
  }
  let body: PruneRequestBody = {};
  if (bodyBytes > 0) {
    try {
      body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as PruneRequestBody;
    }
    catch { return send(res, 400, "invalid JSON body"); }
  }
  const keepLatest = body.keepLatest ?? 1;
  const dryRun = body.dryRun !== false; // default true: explicit opt-in to delete
  if (!PRUNE_ROOTS.length) {
    return send(res, 403, "prune disabled: no prune roots configured");
  }
  let roots = PRUNE_ROOTS;
  if (body.roots !== undefined) {
    try { roots = normalizePruneRoots(body.roots); }
    catch (e) { return send(res, 400, (e as Error).message); }
    if (!roots.length || roots.some((r) => !PRUNE_ROOTS.includes(r))) {
      return send(res, 400,
        `roots must be a non-empty subset of configured prune roots ${PRUNE_ROOTS}`);
    }
  }
  if (!dryRun && !AUTH_TOKEN) {
    return send(res, 403,
      "real prune requires a configured bridge auth token");
  }
  // Jail check: prune addresses absolute vault paths, so refuse when the
  // bridge is jailed away from any effective prune root.
  const effectiveRoots = effectivePruneRoots(
    { roots, testRoot: PRUNE_TEST_ROOT });
  if (ROOT !== "/" && effectiveRoots.some(
      (r) => r !== ROOT && !r.startsWith(ROOT + "/"))) {
    return send(res, 403,
      `prune refused: bridge root jail ${ROOT} does not contain prune roots`);
  }
  if (pruneInProgress) return send(res, 409, "prune already in progress");
  pruneInProgress = true;
  try {
    await ensureFresh(true);
    const sets: DatedSet[] = [];
    const parents: Record<string, { path: string; missing: boolean }> = {};
    for (const root of roots) {
      const parent = datedSetsParent(root, { testRoot: PRUNE_TEST_ROOT });
      let resolved: ResolvedVaultPath | null = null;
      try { resolved = await resolve(parent); }
      catch (e) { if (errExitCode(e) !== 4) throw e; }
      if (!resolved || !resolved.node) {
        parents[root] = { path: parent, missing: true };
        continue;
      }
      parents[root] = { path: parent, missing: false };
      const jid = resolved.node.journalId || resolved.journalId;
      const { children } = await listDir(parent, jid, resolved.node.nodeId);
      for (const child of children) {
        sets.push({ root: parent, date: child.name,
                    path: `${parent}/${child.name}`, isDir: child.isDir });
      }
    }
    let selection;
    try { selection = selectPruneSets(sets, { keepLatest: keepLatest as number, roots: effectiveRoots }); }
    catch (e) {
      if (e instanceof PruneScopeError) return send(res, 400, e.message);
      throw e;
    }
    // Plan every set first (scope guard + full tree walk): the manifest
    // lists exactly what would be deleted, and a planning failure aborts
    // before anything is deleted.
    const plans: SoftDeleteSummary[] = [];
    for (const s of selection.prune) {
      plans.push(await client.softDeleteNode(s.path,
        { dryRun: true, roots, testRoot: PRUNE_TEST_ROOT, refresh: false }));
    }
    const trashBefore = {
      count: (await client.listSoftDeleted()).length,
      size: await client.trashSize(),
    };
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const manifestPath = path.join(MANIFEST_DIR,
      `prune-manifest-${stamp}-${process.pid}.json`);
    const manifest: PruneManifest = {
      ts: new Date().toISOString(), dryRun, keepLatest, roots,
      testMode: !!PRUNE_TEST_ROOT, testRoot: PRUNE_TEST_ROOT,
      parents,
      keep: selection.keep.map((s) => s.path),
      ignored: selection.ignored.map((s) => s.path),
      prune: plans, trashBefore, outcome: null,
    };
    writeManifest(manifestPath, manifest); // durable BEFORE any delete
    log({ event: "prune-start", dryRun, keepLatest, roots,
          testMode: !!PRUNE_TEST_ROOT,
          keep: manifest.keep, prune: plans.map((p) => p.path),
          manifest: path.basename(manifestPath) });
    const results: PruneResultEntry[] = [];
    if (!dryRun) {
      for (const plan of plans) {
        try {
          const r = await client.softDeleteNode(plan.path,
            { dryRun: false, roots, testRoot: PRUNE_TEST_ROOT, refresh: false,
              refreshAfter: false });
          results.push({ path: r.path, deletedCount: r.deletedCount,
                         fileCount: r.fileCount, totalBytes: r.totalBytes });
          invalidate(parentOf(plan.path));
          log({ event: "prune-set-done", path: r.path,
                deletedCount: r.deletedCount, totalBytes: r.totalBytes });
        } catch (e) {
          const err = e as { message?: unknown; deletedSoFar?: unknown };
          results.push({ path: plan.path,
                         error: String(err.message || e).slice(0, 300),
                         deletedSoFar: err.deletedSoFar ?? null });
          manifest.outcome = { results, finishedAt: new Date().toISOString(),
                               error: "stopped at first failing set" };
          writeManifest(manifestPath, manifest);
          log({ event: "prune-error", path: plan.path,
                error: String(err.message || e).slice(0, 300) });
          return send(res, 500, JSON.stringify({
            dryRun, keepLatest, manifest: path.basename(manifestPath),
            results }), { "Content-Type": "application/json" });
        }
      }
      await ensureFresh(true);
    }
    const trashAfter = {
      count: (await client.listSoftDeleted()).length,
      size: await client.trashSize(),
    };
    manifest.outcome = { results, trashAfter,
                         finishedAt: new Date().toISOString() };
    writeManifest(manifestPath, manifest);
    log({ event: "prune-done", dryRun,
          pruned: results.map((r) => r.path), trashBefore, trashAfter });
    return send(res, 200, JSON.stringify({
      dryRun, keepLatest, testMode: !!PRUNE_TEST_ROOT,
      manifest: path.basename(manifestPath),
      keep: manifest.keep, ignored: manifest.ignored, parents,
      pruned: dryRun
        ? plans.map((p) => ({ path: p.path, fileCount: p.fileCount,
                              totalBytes: p.totalBytes }))
        : results,
      trashBefore, trashAfter,
    }), { "Content-Type": "application/json" });
  } finally {
    pruneInProgress = false;
  }
}

async function handle(req: http.IncomingMessage, res: http.ServerResponse) {
  const t0 = Date.now();
  const url = new URL(req.url as string, "http://bridge");
  let urlPath: string;
  try { urlPath = decodeURIComponent(url.pathname); }
  catch { return send(res, 400, "bad path"); }
  if (urlPath.split("/").includes("..")) return send(res, 400, "bad path");
  if (urlPath.startsWith("/dav/uploads/")) {
    // Nextcloud chunked uploads need DELETE to purge; deletes are disabled,
    // so refuse the whole flow cleanly. Use nextcloud_chunk_size = 0.
    log({ method: req.method, path: urlPath, status: 405, ms: Date.now() - t0, bytes: 0 });
    return send(res, 405,
      "chunked uploads unsupported (deletes disabled); set nextcloud_chunk_size = 0");
  }
  const stripped = stripDavPrefix(urlPath);
  const davPrefix = stripped.prefix;
  urlPath = stripped.path;
  const vaultPath = toVaultPath(urlPath);
  let status = 500, bytes = 0;
  try {
    if (!checkAuth(req)) {
      status = 401;
      return send(res, status, "unauthorized",
        { "WWW-Authenticate": 'Basic realm="nordlocker-bridge"' });
    }
    if (req.method === "POST" && urlPath === "/__prune-dated-sets") {
      await handlePrune(req, res);
      status = res.statusCode;
      return;
    }
    switch (req.method) {
      case "OPTIONS": {
        status = 200;
        return send(res, status, "", {
          DAV: "1",
          Allow: "OPTIONS, PROPFIND, GET, HEAD, PUT, MKCOL, MOVE",
        });
      }
      case "DELETE": case "LOCK": case "UNLOCK": case "PROPPATCH": {
        status = 405;
        return send(res, status, "method not allowed (deletes disabled)");
      }
      case "PROPFIND": {
        await ensureFresh();
        const depth = req.headers.depth ?? "1";
        const { node, journalId, parentId } = await resolve(vaultPath);
        if (vaultPath !== ROOT && !node) { status = 404; return send(res, status, "not found"); }
        const entries: PropfindEntry[] = [{ href: davPrefix + hrefFor(urlPath, !node || node.isDir), node, vaultPath }];
        if (depth !== "0" && (!node || node.isDir)) {
          const jid = node ? (node.journalId || journalId) : journalId;
          const pid = node ? node.nodeId : parentId;
          const { children } = await listDir(vaultPath, jid, pid);
          for (const child of children) {
            const childVault = (vaultPath === "/" ? "" : vaultPath) + "/" + child.name;
            const childUrl = (urlPath.replace(/\/$/, "")) + "/" + child.name;
            entries.push({ href: davPrefix + hrefFor(childUrl, child.isDir), node: child, vaultPath: childVault });
          }
        }
        status = 207;
        return send(res, status, propfindXml(entries),
          { "Content-Type": "application/xml; charset=utf-8" });
      }
      case "HEAD": case "GET": {
        if (urlPath === "/__health" && req.method === "GET") {
          status = 200;
          return send(res, status, JSON.stringify({ ok: true }),
            { "Content-Type": "application/json" });
        }
        if (urlPath === "/__quota" && req.method === "GET") {
          const q = await client.quota();
          status = 200;
          return send(res, status, JSON.stringify(q),
            { "Content-Type": "application/json" });
        }
        await ensureFresh();
        const { node } = await resolve(vaultPath);
        if (!node) { status = 404; return send(res, status, "not found"); }
        if (node.isDir) { status = 405; return send(res, status, "is a directory"); }
        const nodeSize = node.size as number; // file nodes carry a size
        const headers: http.OutgoingHttpHeaders = {
          "Content-Type": "application/octet-stream",
          "Content-Length": nodeSize,
          ETag: etagFor(vaultPath, node),
          "Last-Modified": new Date(nodeMtimeMs(vaultPath, node)).toUTCString(),
          "Accept-Ranges": "bytes",
        };
        if (req.method === "HEAD") { status = 200; return send(res, status, "", headers); }
        // Range: serve by streaming and discarding the prefix (core has no
        // ranged download). Correct bytes, full download cost.
        let start = 0, end = nodeSize - 1;
        const range = req.headers.range;
        if (range) {
          const m = range.match(/^bytes=(\d*)-(\d*)$/);
          if (!m) { status = 416; return send(res, status, "bad range"); }
          if (m[1] === "" && m[2] === "") { status = 416; return send(res, status, "bad range"); }
          if (m[1] === "") { start = Math.max(0, nodeSize - Number(m[2])); }
          else { start = Number(m[1]); if (m[2] !== "") end = Math.min(end, Number(m[2])); }
          if (start > end || start >= nodeSize) {
            status = 416;
            return send(res, status, "range not satisfiable",
              { "Content-Range": `bytes */${nodeSize}` });
          }
          headers["Content-Range"] = `bytes ${start}-${end}/${nodeSize}`;
          headers["Content-Length"] = end - start + 1;
          status = 206;
        } else status = 200;
        // Serialize downloads: NLCore downloadContent is not safe under
        // concurrent calls — rclone multi-thread range reads of one file
        // returned full-size but corrupted bytes, different on every
        // attempt (observed in production verification). One download at a time
        // is correct; range reads queue and each streams from the start.
        return await withPathLock("download", async () => {
          await acquire();
          try {
            res.writeHead(status, headers);
            let pos = 0;
            const sink = async (buf: Buffer): Promise<void> => {
              const chunkStart = pos; pos += buf.length;
              const from = Math.max(start, chunkStart);
              const to = Math.min(end + 1, pos);
              if (to <= from) return;
              const slice = buf.subarray(from - chunkStart, to - chunkStart);
              bytes += slice.length;
              if (!res.write(slice)) {
                await new Promise<void>((r) => res.once("drain", () => r()));
              }
              if (res.destroyed) throw new Error("client disconnected");
            };
            await client.downloadNodeToSink(node, sink);
            res.end();
          } finally { release(); }
        });
      }
      case "MKCOL": {
        return await withPathLock("mkcol:" + vaultPath, async () => {
          await ensureFresh();
          let resolved: ResolvedVaultPath;
          try { resolved = await resolve(vaultPath); }
          catch (e) {
            if (errExitCode(e) === 4) { status = 409; return send(res, status, "parent missing"); }
            throw e;
          }
          if (resolved.node) {
            if (resolved.node.isDir) { status = 201; return send(res, status, ""); }
            status = 405; return send(res, status, "file exists");
          }
          const node = await client.mkdirIn(resolved.journalId, resolved.parentId,
            resolved.name, { refreshAfter: false });
          const parentCache = listCache.get(resolved.parentPath);
          if (parentCache) parentCache.children.push(node);
          status = 201;
          return send(res, status, "");
        });
      }
      case "PUT": {
        await ensureFresh();
        let resolved: ResolvedVaultPath;
        try { resolved = await resolve(vaultPath); }
        catch (e) {
          if (errExitCode(e) === 4) { status = 409; return send(res, status, "parent missing"); }
          throw e;
        }
        const existing = resolved.node;
        if (existing && (!VERSIONING || existing.isDir ||
            isUnderVersions(vaultPath, { root: ROOT }))) {
          // Copy semantics: never overwrite in place. With versioning on,
          // a changed file is handled below by moving the old node to
          // .versions first; dirs and .versions itself always conflict.
          // Drain body so rclone sees the 409.
          req.resume();
          status = 409;
          return send(res, status, "destination exists (overwrite disabled)");
        }
        if (inflightPuts.has(vaultPath)) {
          req.resume();
          status = 409;
          return send(res, status, "upload already in flight");
        }
        inflightPuts.add(vaultPath);
        await acquire();
        const hash = createHash("sha1");
        let sha1Hex: string | null = null;
        let spooled: SpooledBody | null = null;
        try {
          const lenHeader = req.headers["content-length"];
          const uploadOpts = {
            parent: { journalId: resolved.journalId, parentId: resolved.parentId },
            skipExistingCheck: true, refreshAfter: false,
          };
          if (existing) {
            // Versioning path. A size difference proves "changed" without
            // reading the body (large files stream); same/unknown size
            // spools+hashes so identical content is a no-op, not a version.
            let cls = classifyExistingPut({
              existingIsDir: false, existingSize: existing.size as number,
              contentLength: lenHeader !== undefined ? Number(lenHeader) : null,
              metaSha1: meta[vaultPath]?.sha1 ?? null,
            });
            if (cls === "need-hash") {
              spooled = await spoolBody(req, hash);
              sha1Hex = hash.digest("hex");
              cls = classifyExistingPut({
                existingIsDir: false, existingSize: existing.size as number,
                contentLength: spooled.size,
                metaSha1: meta[vaultPath]?.sha1 ?? null, bodySha1: sha1Hex,
              });
            }
            if (cls === "identical") {
              // No-op success (not 409: a 409 would fail every rclone copy
              // of a touched-but-identical file). Refresh sidecar mtime so
              // the next copy skips client-side. No version created.
              const ocMtime = Number(req.headers["x-oc-mtime"]);
              const entry = meta[vaultPath];
              if (ocMtime > 0 && entry) {
                entry.mtimeMs = ocMtime * 1000;
                saveMeta();
              }
              log({ event: "put-identical", path: vaultPath,
                    size: existing.size });
              status = 204;
              return send(res, status, "");
            }
            // changed: preserve old node under .versions, then PUT fresh.
            // If the upload then fails, dest is absent (retry succeeds)
            // and old content survives in .versions.
            await moveExistingToVersions(vaultPath, existing);
          }
          let result: UploadResult;
          if (spooled) {
            const spool = spooled;
            const fd = fs.openSync(spool.tmp, "r");
            try {
              result = await client.uploadReader(vaultPath, spool.size,
                (at, buf, n) => {
                  const want = Math.min(n, Math.max(0, spool.size - at));
                  if (want > 0) fs.readSync(fd, buf, 0, want, at);
                  return want;
                }, uploadOpts);
            } finally { fs.closeSync(fd); }
            bytes = spool.size;
          } else if (lenHeader !== undefined) {
            const size = Number(lenHeader);
            const queue = new BodyQueue(req);
            result = await client.uploadReader(vaultPath, size,
              (at, buf, n) => queue.readInto(buf, Math.min(n, size - at), hash),
              uploadOpts);
            sha1Hex = hash.digest("hex");
            bytes = size;
          } else {
            spooled = await spoolBody(req, hash);
            sha1Hex = hash.digest("hex");
            const spool = spooled;
            const fd = fs.openSync(spool.tmp, "r");
            try {
              result = await client.uploadReader(vaultPath, spool.size,
                (at, buf, n) => {
                  const want = Math.min(n, Math.max(0, spool.size - at));
                  if (want > 0) fs.readSync(fd, buf, 0, want, at);
                  return want;
                }, uploadOpts);
            } finally { fs.closeSync(fd); }
            bytes = spool.size;
          }
          const ocMtime = Number(req.headers["x-oc-mtime"]);
          meta[vaultPath] = {
            mtimeMs: ocMtime > 0 ? ocMtime * 1000 : Date.now(),
            sha1: sha1Hex, size: bytes,
          };
          saveMeta();
          const parentCache = listCache.get(resolved.parentPath);
          if (parentCache && result.node && !existing) {
            parentCache.children.push(result.node);
          } else invalidate(resolved.parentPath);
          status = 201;
          return send(res, status, "", { ETag: etagFor(vaultPath, result.node || ({} as NodeInfo)) });
        } finally {
          if (spooled) fs.rmSync(spooled.tmp, { force: true });
          release();
          inflightPuts.delete(vaultPath);
        }
      }
      case "MOVE": {
        const dest = req.headers.destination;
        if (!dest) { status = 400; return send(res, status, "missing Destination"); }
        let destPath: string;
        try { destPath = decodeURIComponent(new URL(dest as string).pathname); }
        catch { status = 400; return send(res, status, "bad Destination"); }
        if (destPath.split("/").includes("..")) { status = 400; return send(res, status, "bad Destination"); }
        const destVault = toVaultPath(stripDavPrefix(destPath).path);
        await ensureFresh();
        const src = await resolve(vaultPath);
        if (!src.node) { status = 404; return send(res, status, "not found"); }
        const srcNode = src.node;
        let dst: ResolvedVaultPath;
        try { dst = await resolve(destVault); }
        catch (e) {
          if (errExitCode(e) === 4) { status = 409; return send(res, status, "destination parent missing"); }
          throw e;
        }
        if (dst.node) {
          status = 409;
          return send(res, status, "destination exists (overwrite disabled)");
        }
        await withPathLock("move:" + destVault, () =>
          client.moveNode(srcNode, dst.journalId, dst.parentId,
            dst.name, { refreshAfter: false }));
        // Update sidecar meta keys (file or subtree).
        for (const k of Object.keys(meta)) {
          if (k === vaultPath || k.startsWith(vaultPath + "/")) {
            meta[destVault + k.slice(vaultPath.length)] = meta[k];
            delete meta[k];
          }
        }
        saveMeta();
        invalidate(src.parentPath); invalidate(dst.parentPath);
        status = 201;
        return send(res, status, "");
      }
      default: {
        status = 405;
        return send(res, status, "method not allowed");
      }
    }
  } catch (e) {
    const code = e instanceof NLError ? e.exitCode : 0;
    status = code === 4 ? 404 : code === 5 ? 409 : code === 8 ? 507
      : code === 3 ? 401 : 500;
    if (status !== 404) {
      log({ event: "error", method: req.method, path: urlPath, status,
            error: String(errMessage(e)).slice(0, 300) });
    }
    if (!res.headersSent) return send(res, status, String(errMessage(e)).slice(0, 300));
    res.destroy();
  } finally {
    log({ method: req.method, path: urlPath, status, ms: Date.now() - t0, bytes });
  }
}

try {
  client = await NLClient.open({ log: (s) => log({ event: "client", msg: String(s).slice(0, 300) }) });
} catch (e) {
  log({ event: "startup-failed", error: String(errMessage(e)).slice(0, 300),
        exitCode: e instanceof NLError ? e.exitCode : 7 });
  process.exit(e instanceof NLError ? e.exitCode : 7);
}
await ensureFresh(true);
const server = http.createServer((req, res) => {
  handle(req, res).catch((e: unknown) => {
    log({ event: "unhandled", error: String(errMessage(e)).slice(0, 300) });
    if (!res.headersSent) send(res, 500, "internal error");
  });
});
server.headersTimeout = 120000;
server.requestTimeout = 0; // large PUT/GET may run for hours
setInterval(() => {
  client.maybeRenew((s) => log({ event: "renew", msg: s }))
    .catch((e: unknown) => log({ event: "renew-error", error: String((e as Error).message).slice(0, 200) }));
}, 15 * 60 * 1000).unref();
process.on("SIGTERM", () => { log({ event: "shutdown" }); server.close(() => process.exit(0)); });
server.listen(PORT, HOST, () => {
  log({ event: "ready", host: HOST, port: PORT, root: ROOT,
        maxConcurrent: MAX_CONCURRENT, auth: !!AUTH_TOKEN,
        versioning: VERSIONING, pruneRoots: PRUNE_ROOTS,
        pruneTestRoot: PRUNE_TEST_ROOT });
  if (PRUNE_TEST_ROOT) {
    log({ event: "prune-test-mode",
          warning: `prune scope shifted under ${PRUNE_TEST_ROOT} ` +
            "(NL_PRUNE_TEST_ROOT set; unset for production scope)" });
  }
});
