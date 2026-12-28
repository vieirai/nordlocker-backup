// First-run fetch of the pinned Nord web assets (NLCore WASM + glue).
//
// The proprietary Nord assets are NEVER shipped in this repo or the Docker
// image. On first run they are downloaded from Nord's own CDN
// (https://cloud.nordlocker.com/assets/...) into the /config volume and
// verified against the SHA-256 manifest shipped in this repo
// (assets/MANIFEST.sha256). Any mismatch fails closed: the partial file is
// deleted and startup aborts. The client library re-verifies the same
// manifest on every open (canary), so tampered/corrupt assets never run.
//
// If Nord has rotated/removed these pinned files, the download will 404 or
// hash-mismatch; the error says so plainly. Updating the pin is a code
// change (new manifest + re-test), never a silent fallback.
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

export interface AssetManifestEntry {
  sha256: string;
  relPath: string;
}

export type AssetFetch = (
  url: string,
  init?: RequestInit,
) => Promise<Response>;

export interface EnsureAssetsOptions {
  webDir: string;
  baseUrl: string;
  log?: (message: string) => void;
  manifestPath?: string;
  fetchImpl?: AssetFetch;
}

export interface EnsureAssetsResult {
  downloaded: string[];
  present: string[];
}

const REPO_MANIFEST = path.join(
  path.dirname(fileURLToPath(import.meta.url)), "..", "..", "assets",
  "MANIFEST.sha256");

export function readManifest(
  manifestPath: string = REPO_MANIFEST,
): AssetManifestEntry[] {
  const entries: AssetManifestEntry[] = [];
  for (const line of fs.readFileSync(manifestPath, "utf8").trim().split("\n")) {
    const m = line.match(/^([0-9a-f]{64})\s+(.+)$/);
    if (m) entries.push({ sha256: m[1], relPath: m[2].trim() });
  }
  if (!entries.length) throw new Error(`asset manifest empty: ${manifestPath}`);
  return entries;
}

const sha256File = (p: string): string =>
  createHash("sha256").update(fs.readFileSync(p)).digest("hex");

// Ensure every pinned asset exists under webDir with the pinned hash.
// Returns {downloaded: [...], present: [...]}. Throws (fail-closed) on
// network error, HTTP error, or hash mismatch.
export async function ensureAssets({
  webDir,
  baseUrl,
  log = () => {},
  manifestPath = REPO_MANIFEST,
  fetchImpl = fetch,
}: EnsureAssetsOptions): Promise<EnsureAssetsResult> {
  const entries = readManifest(manifestPath);
  const downloaded: string[] = [], present: string[] = [];
  for (const { sha256, relPath } of entries) {
    const dest = path.join(webDir, relPath);
    if (fs.existsSync(dest) && sha256File(dest) === sha256) {
      present.push(relPath);
      continue;
    }
    const name = path.basename(relPath);
    const url = `${baseUrl.replace(/\/+$/, "")}/${name}`;
    log(`fetching pinned Nord asset ${name} from Nord CDN (first run)`);
    let res: Response;
    try {
      res = await fetchImpl(url, {
        headers: { "User-Agent": "nordlocker-backup asset fetch" },
        redirect: "follow",
      });
    } catch (e) {
      const message = e instanceof Error ? e.message : String(e);
      throw new Error(
        `could not download pinned asset ${name} (${message}). ` +
        `Check network/DNS from the container, then restart.`);
    }
    if (!res.ok) {
      throw new Error(
        `pinned asset ${name} download failed: HTTP ${res.status}. ` +
        `Nord may have rotated the pinned web release (5.11.9); ` +
        `this build cannot run until the pin is updated and re-tested. ` +
        `Refusing to substitute unverified assets.`);
    }
    const data = Buffer.from(await res.arrayBuffer());
    const hash = createHash("sha256").update(data).digest("hex");
    if (hash !== sha256) {
      throw new Error(
        `pinned asset ${name} hash mismatch (got ${hash}, expected ` +
        `${sha256}). Nord may have rotated the pinned web release, or the ` +
        `download was tampered with. Refusing to run unverified assets.`);
    }
    fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
    const tmp = dest + ".tmp";
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    fs.renameSync(tmp, dest);
    downloaded.push(relPath);
  }
  // The canary in the client library reads $NL_WEB_DIR/MANIFEST.sha256.
  fs.mkdirSync(webDir, { recursive: true, mode: 0o700 });
  fs.copyFileSync(manifestPath, path.join(webDir, "MANIFEST.sha256"));
  return { downloaded, present };
}
