// Changed-file versioning pure logic for the bridge PUT handler.
// No I/O — unit-testable offline.
//
// Design (rename-to-versions, chosen over dated-delta): when a PUT targets
// an existing file with different content, the existing node is MOVED to
//   <root>/.versions/<YYYY-MM-DD>/<original path relative to root>
// (root = NL_BRIDGE_ROOT, "/" by default, so /.versions/<date>/...
// in the vault; inside the jail when jailed for dummy tests), then the PUT
// proceeds at the original path. The live tree always holds the newest
// content at its real path, so `rclone copy` succeeds on changed files and
// skips on re-run via the sidecar meta. Old versions accumulate under
// .versions (outside every copy/check tree); there is no auto-prune for
// them — deletes stay disabled there, cleanup is manual via the official
// client if ever needed.

export const VERSIONS_DIR = ".versions";

export interface VersionPathOptions {
  root?: string;
  date?: string;
}

export interface PickVersionPathOptions extends VersionPathOptions {
  exists: (path: string) => Promise<boolean>;
}

export interface ClassifyExistingPutOptions {
  existingIsDir: boolean;
  existingSize: number;
  contentLength?: number | null;
  metaSha1?: string | null;
  bodySha1?: string | null;
  underVersions?: boolean;
}

export type ExistingPutClassification =
  | "conflict"
  | "identical"
  | "changed"
  | "need-hash";

// UTC date stamp for the version folder. UTC (not local) so the path does
// not depend on container timezone.
export function versionDateStamp(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10);
}

// versionPathFor("/photos/a/b.jpg", {root:"/", date:"2026-01-01"})
//   -> "/.versions/2026-01-01/photos/a/b.jpg"
// With a jail root "/backups" and vaultPath inside it, versions stay
// inside the jail: "/backups/.versions/<date>/...".
export function versionPathFor(vaultPath: string,
                               { root = "/", date }: VersionPathOptions = {}): string {
  const rootParts = String(root).split("/").filter(Boolean);
  const parts = String(vaultPath).split("/").filter(Boolean);
  const rel = parts.slice(rootParts.length);
  if (!rel.length) throw new Error(`versionPathFor: empty path ${vaultPath}`);
  return "/" + [...rootParts, VERSIONS_DIR, date, ...rel].join("/");
}

export function isUnderVersions(vaultPath: string,
                                { root = "/" }: { root?: string } = {}): boolean {
  const rootParts = String(root).split("/").filter(Boolean);
  const parts = String(vaultPath).split("/").filter(Boolean);
  return parts[rootParts.length] === VERSIONS_DIR;
}

// Collision candidate: first choice is the plain version path; if taken,
// append -v2, -v3, ... to the full file name (photo.jpg -> photo.jpg-v2).
// `exists(path)` is injected so this stays pure/testable.
export async function pickVersionPath(vaultPath: string,
                                      { root = "/", date, exists }: PickVersionPathOptions): Promise<string> {
  const base = versionPathFor(vaultPath, { root, date });
  if (!(await exists(base))) return base;
  for (let n = 2; ; n++) {
    const candidate = `${base}-v${n}`;
    if (!(await exists(candidate))) return candidate;
  }
}

// Classify a PUT whose destination already exists. Returns one of:
//   "conflict"   -> 409, never overwrite (dir dest, .versions dest, or
//                   versioning disabled — decided by caller)
//   "identical"  -> same size and same SHA1 as sidecar meta: no-op success,
//                   no version created, sidecar mtime refreshed so rclone
//                   skips next run
//   "changed"    -> move existing to .versions, then accept the PUT
//   "need-hash"  -> size matches (or unknown) but body hash not yet known:
//                   caller must spool+hash the body, then re-classify with
//                   bodySha1 set
// A size difference alone proves "changed" without reading the body, so
// large changed files stream without spooling. Same size with no sidecar
// hash (uploaded outside the bridge) cannot be proven identical, so it is
// treated as "changed": the old node is preserved under .versions and the
// new PUT writes fresh meta, after which re-runs skip.
export function classifyExistingPut({ existingIsDir, existingSize,
                                      contentLength = null, metaSha1 = null,
                                      bodySha1 = null, underVersions = false }: ClassifyExistingPutOptions): ExistingPutClassification {
  if (existingIsDir || underVersions) return "conflict";
  if (contentLength != null && Number(contentLength) !== Number(existingSize)) {
    return "changed";
  }
  if (bodySha1 == null) return "need-hash";
  if (metaSha1 && bodySha1 === metaSha1 &&
      (contentLength == null || Number(contentLength) === Number(existingSize))) {
    return "identical";
  }
  return "changed";
}
