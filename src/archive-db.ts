// Archive database-discovery helpers, kept separate from the supervisor so
// the traversal and exclusion rules are unit-testable offline.
import * as fs from "node:fs";
import * as path from "node:path";

export type WalkFilePredicate = (filePath: string) => boolean;
export type WalkSkipPath = (fullPath: string, isDirectory: boolean) => boolean;

export interface WalkFilesOptions {
  cap?: number;
  skipPath?: WalkSkipPath | null;
}

export interface WalkFilesResult {
  files: string[];
  truncated: boolean;
  unreadableDirs: number;
}

function segmentRegex(segment: string): RegExp {
  const escaped = segment.replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`);
}

function segmentsMatch(
  patternSegments: string[],
  pathSegments: string[],
): boolean {
  if (patternSegments.length !== pathSegments.length) return false;
  return patternSegments.every((segment, i) =>
    segmentRegex(segment).test(pathSegments[i]));
}

// Match the subset of GNU tar exclude patterns this project documents:
// exact member paths, segment wildcards (appdata/*/logs), basename
// patterns (*.sock), and subtree patterns ending in /*. A subtree pattern
// also matches its root directory so directory traversal can prune it
// instead of walking a large excluded tree merely to skip every file.
export function matchesArchiveExclude(
  memberPath: string,
  patterns: readonly string[] | null | undefined,
): boolean {
  const cleanPath = String(memberPath).replace(/^\/+|\/+$/g, "");
  if (!cleanPath) return false;
  const pathSegments = cleanPath.split("/");
  for (const rawPattern of patterns || []) {
    const pattern = String(rawPattern).trim().replace(/^\/+|\/+$/g, "");
    if (!pattern) continue;
    if (!pattern.includes("/")) {
      if (segmentRegex(pattern).test(pathSegments.at(-1) ?? "")) return true;
      continue;
    }
    const patternSegments = pattern.split("/");
    if (segmentsMatch(patternSegments, pathSegments)) return true;
    if (pattern.endsWith("/*")) {
      const rootSegments = patternSegments.slice(0, -1);
      if (segmentsMatch(rootSegments, pathSegments)) return true;
      // Prune ancestors of an exact excluded subtree root as well:
      // appdata/plex is an ancestor of appdata/plex/.../Cache/*, but
      // walking appdata/plex itself is still required for other files,
      // so only the root match above is a prune. No ancestor pruning.
    }
  }
  return false;
}

// Walk the whole tree looking for matching files. The cap applies to
// matched files only, never to the number of files/directories visited:
// appdata trees routinely contain well over 100k files but only dozens
// of SQLite databases. Symlinks are not followed (cycle and
// outside-the-source safety); unreadable directories are counted and
// skipped rather than aborting discovery.
export function walkFiles(
  root: string,
  predicate: WalkFilePredicate,
  { cap = 20000, skipPath = null }: WalkFilesOptions = {},
): WalkFilesResult {
  const files: string[] = [];
  let truncated = false;
  let unreadableDirs = 0;
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    if (dir === undefined) continue;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      unreadableDirs++;
      continue;
    }
    // Deterministic order makes caps, logs and tests reproducible.
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (skipPath && skipPath(full, entry.isDirectory())) continue;
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile() && predicate(full)) {
        if (files.length >= cap) {
          truncated = true;
          return { files, truncated, unreadableDirs };
        }
        files.push(full);
      }
    }
  }
  files.sort();
  return { files, truncated, unreadableDirs };
}

// Plex databases use custom collations/tokenizers that the stock sqlite3
// binary does not know. Their online .backup copies are still valid;
// quick_check merely cannot evaluate those objects. Treat only that
// specific diagnostic as a warning. Any other quick_check result remains
// a strict failure when ARCHIVE_SQLITE_STRICT is enabled.
export function isBenignSqliteQuickCheck(
  output: string | null | undefined,
): boolean {
  return /unknown tokenizer:\s*collating|unknown collation sequence/i
    .test(String(output || ""));
}

// Postgres dumps and the pre-archive hook describe the whole archive run,
// not each source. Attach them to the first archive source only (appdata
// in the normal appdata+flash layout), never duplicate them into flash.
export function includeSharedDumpsForSource(index: number): boolean {
  return index === 0;
}
