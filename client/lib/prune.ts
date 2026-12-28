// Scoped-prune pure logic: scope guard, dated-set selection, tree planning.
// No I/O, no core calls — unit-testable offline with a mocked client.
//
// Deletes are otherwise disabled everywhere in this project. The ONE
// permitted delete is soft-deleting dated archive sets beyond the retained
// latest ones, under explicitly configured prune roots only:
//
//   <pruneRoot>/<YYYY-MM-DD>/...     e.g. /backups/appdata/2026-01-01/...
//
// Prune roots come from configuration (bridge env NL_PRUNE_ROOTS, set by the
// supervisor from ARCHIVE_SOURCES when RETENTION_KEEP >= 1). With no roots
// configured, prune refuses everything. Soft delete only (30-day trash =
// version history; counts against quota until expiry). There is deliberately
// NO hard-delete helper here.
//
// Test mode: an explicit testRoot (bridge env NL_PRUNE_TEST_ROOT) shifts the
// allowed prefix to <testRoot><pruneRoot>/<date>/... so the exact same
// structure can be dummy-tested live under /nordlocker-backup-test.
// testRoot itself is validated to live under /nordlocker-backup-test.
// Default: no testRoot, configured roots only.

export interface PruneRootOptions {
  roots?: string | readonly string[] | null;
  testRoot?: string | null;
}

export interface PruneScope {
  root: string;
  kind: string;
  date: string;
  path: string;
  testRoot: string | null;
}

// One dated archive set as listed under a prune root (bridge listings).
export interface DatedSet {
  root: string;
  date: string;
  path: string;
  isDir: boolean;
}

export interface PruneSelection<T extends DatedSet = DatedSet> {
  keep: T[];
  prune: T[];
  ignored: T[];
}

// Minimal node shape planTreeDelete walks (NLClient's NodeInfo satisfies it).
export interface PruneTreeNode {
  name: string;
  isDir: boolean;
  size?: number | null;
  mountedRoot?: unknown;
}

export interface TreeDeleteEntry<T extends PruneTreeNode = PruneTreeNode> {
  path: string;
  node: T;
  isDir: boolean;
  size: number;
}

export interface TreeDeletePlan<T extends PruneTreeNode = PruneTreeNode> {
  entries: TreeDeleteEntry<T>[];
  fileCount: number;
  dirCount: number;
  totalBytes: number;
}

export class PruneScopeError extends Error {
  declare readonly code: "PRUNE_SCOPE";
  declare readonly exitCode: 2;
  constructor(message: string) {
    super(message);
    this.name = "PruneScopeError";
    this.code = "PRUNE_SCOPE";
    this.exitCode = 2;
  }
}

const DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const SEGMENT_RE = /^[A-Za-z0-9._-]+$/;

// True only for a real calendar date in YYYY-MM-DD form (2026-02-30 is not).
export function isValidDateName(name: unknown): boolean {
  const m = DATE_RE.exec(String(name || ""));
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 &&
    dt.getUTCDate() === d;
}

function cleanSegments(p: unknown, what: string): string[] {
  if (typeof p !== "string" || !p.startsWith("/") ||
      /[\\\0-\x1f\x7f]/.test(p) || p.includes("//")) {
    throw new PruneScopeError(`${what}: malformed path: ${JSON.stringify(p)}`);
  }
  const path = p.length > 1 ? p.replace(/\/+$/, "") : p;
  const segments = path.split("/").filter(Boolean);
  if (segments.some((s) => s === "." || s === ".." || !SEGMENT_RE.test(s))) {
    throw new PruneScopeError(`${what}: bad segment in path: ${p}`);
  }
  return segments;
}

// Validate/normalise one configured prune root, e.g. "/backups/appdata".
// The vault root itself and the versioning tree can never be prune roots.
export function validatePruneRoot(root: unknown): string {
  const segments = cleanSegments(root, "prune root");
  if (!segments.length) {
    throw new PruneScopeError("prune root must not be the vault root /");
  }
  if (segments[0] === ".versions") {
    throw new PruneScopeError(`prune root must not be under /.versions: ${root}`);
  }
  if (isValidDateName(segments.at(-1))) {
    throw new PruneScopeError(
      `prune root must be the parent of dated sets, not a dated set: ${root}`);
  }
  return "/" + segments.join("/");
}

export function normalizePruneRoots(roots?: unknown): string[] {
  if (roots == null) return [];
  const list = Array.isArray(roots) ? roots
    : String(roots).split(",").map((s) => s.trim()).filter(Boolean);
  return [...new Set(list.map(validatePruneRoot))];
}

// Validate/normalise a test-mode root. Must be
// /nordlocker-backup-test/<seg>... with plain segments only.
export function validateTestRoot(testRoot: unknown): string | null {
  if (testRoot == null || testRoot === "") return null;
  const segments = cleanSegments(testRoot, "prune test root");
  if (segments[0] !== "nordlocker-backup-test" || segments.length < 2) {
    throw new PruneScopeError(
      `invalid prune test root (must be /nordlocker-backup-test/<name>...): ${testRoot}`);
  }
  return "/" + segments.join("/");
}

// Effective roots with the test-mode shift applied.
export function effectivePruneRoots({ roots = [], testRoot = null }: PruneRootOptions = {}): string[] {
  const root = validateTestRoot(testRoot);
  const base = normalizePruneRoots(roots);
  return root ? base.map((r) => root + r) : base;
}

// Hard scope guard. Returns {root, kind, date, path, testRoot} for an allowed
// path, throws PruneScopeError for everything else. Allowed:
//   <configuredRoot>/<valid YYYY-MM-DD>[/<anything>]
// (with testRoot shifting every configured root under the test prefix).
// Rejects: unconfigured trees, missing/invalid date, .. or . segments,
// empty segments (//), backslashes, control characters, relative paths.
export function assertPruneScope(p: unknown, { roots = [], testRoot = null }: PruneRootOptions = {}): PruneScope {
  const segments = cleanSegments(p, "prune scope");
  const path = "/" + segments.join("/");
  const effective = effectivePruneRoots({ roots, testRoot });
  if (!effective.length) {
    throw new PruneScopeError(
      `prune scope: no prune roots configured, refusing: ${p}`);
  }
  const sorted = [...effective].sort((a, b) => b.length - a.length);
  for (const root of sorted) {
    const rootSegs = root.split("/").filter(Boolean);
    if (rootSegs.every((s, i) => segments[i] === s) &&
        isValidDateName(segments[rootSegs.length])) {
      return { root, kind: rootSegs.at(-1) as string,
               date: segments[rootSegs.length] as string,
               path, testRoot: validateTestRoot(testRoot) };
    }
  }
  throw new PruneScopeError(
    `prune scope: refusing path outside ` +
    `${effective.map((r) => `${r}/<YYYY-MM-DD>/`).join(", ")}: ${p}`);
}

export function isPruneScoped(p: unknown, opts: PruneRootOptions = {}): boolean {
  try { assertPruneScope(p, opts); return true; } catch { return false; }
}

export function datedSetPath(root: string, date: string, { testRoot = null }: { testRoot?: string | null } = {}): string {
  const [effective] = effectivePruneRoots({ roots: [root], testRoot }) as [string];
  if (!isValidDateName(date)) {
    throw new PruneScopeError(`datedSetPath: bad date ${date}`);
  }
  return `${effective}/${date}`;
}
export function datedSetsParent(root: string, { testRoot = null }: { testRoot?: string | null } = {}): string {
  const [effective] = effectivePruneRoots({ roots: [root], testRoot }) as [string];
  return effective;
}

// Pure prune selection. Input sets: [{root, date, path, isDir}]. Only
// directories with a valid date name under a configured root are candidates;
// anything else is `ignored` and never pruned. Per root, newest-first; first
// keepLatest kept, rest pruned. keepLatest >= 1: latest set never pruned.
export function selectPruneSets<T extends DatedSet>(
    sets: readonly T[],
    { keepLatest = 1, roots = null }:
      { keepLatest?: number; roots?: string | readonly string[] | null } = {},
): PruneSelection<T> {
  if (!Number.isInteger(keepLatest) || keepLatest < 1 || keepLatest > 52) {
    throw new PruneScopeError(
      `keepLatest must be an integer 1..52, got ${keepLatest}`);
  }
  const allowed = roots == null ? null : new Set(normalizePruneRoots(roots));
  const keep: T[] = [], prune: T[] = [], ignored: T[] = [];
  const byRoot = new Map<string, T[]>();
  for (const s of sets) {
    if (!s.root || (allowed && !allowed.has(s.root))) { ignored.push(s); continue; }
    if (!byRoot.has(s.root)) byRoot.set(s.root, []);
    (byRoot.get(s.root) as T[]).push(s);
  }
  for (const group of byRoot.values()) {
    const candidates: T[] = [];
    for (const s of group) {
      if (s.isDir && isValidDateName(s.date)) candidates.push(s);
      else ignored.push(s);
    }
    candidates.sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : 0));
    keep.push(...candidates.slice(0, keepLatest));
    prune.push(...candidates.slice(keepLatest));
  }
  return { keep, prune, ignored };
}

// Collect a delete plan deepest-first. Folder-delete recursion in the core
// is untested, so every node is deleted individually, children first.
// Refuses oversized trees / mounted roots before anything is deleted.
export async function planTreeDelete<T extends PruneTreeNode>(
    rootPath: string, rootNode: T,
    listChildren: (node: T) => Promise<readonly T[]>,
    { maxNodes = 100000 }: { maxNodes?: number } = {},
): Promise<TreeDeletePlan<T>> {
  const entries: TreeDeleteEntry<T>[] = [];
  async function walk(node: T, path: string): Promise<void> {
    if (node.mountedRoot) {
      throw new PruneScopeError(`prune: refusing mounted root at ${path}`);
    }
    if (node.isDir) {
      const children = await listChildren(node);
      for (const child of children) {
        await walk(child, `${path}/${child.name}`);
        if (entries.length > maxNodes) {
          throw new PruneScopeError(
            `prune: tree at ${rootPath} exceeds maxNodes=${maxNodes}, refusing`);
        }
      }
    }
    entries.push({ path, node, isDir: !!node.isDir,
                   size: node.isDir ? 0 : Number(node.size || 0) });
  }
  await walk(rootNode, rootPath);
  return {
    entries,
    fileCount: entries.filter((e) => !e.isDir).length,
    dirCount: entries.filter((e) => e.isDir).length,
    totalBytes: entries.reduce((a, e) => a + e.size, 0),
  };
}
