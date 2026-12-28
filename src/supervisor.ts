#!/usr/bin/env node
// nordlocker-backup supervisor: one container, three jobs.
//
//   1. Run the WebDAV bridge (bridge/server.ts) on 127.0.0.1 only,
//      restarting it if it wedges (health failures, or rclone showing no
//      byte progress for BACKUP_STALL_TIMEOUT during a copy).
//   2. Run scheduled `rclone copy` backups (never sync, never delete)
//      from BACKUP_SOURCES, plus optional dated ARCHIVE_SOURCES sets with
//      scoped retention prune.
//   3. Notify a generic webhook on success/failure.
//
// Modes (container command):
//   serve            default: bridge + scheduler
//   backup [--dry-run]  one backup run now (reuses a running bridge if
//                       exec'd into the serve container, else starts one)
//   check            rclone check --one-way for BACKUP_SOURCES
//   archive          one dated-archive run now (+ prune if enabled)
//   login            interactive Nord Account login (see src/login.ts)
//   quota | status   query the running bridge / print state summary
//   prune [--dry-run]   run scoped retention prune now (dry-run default)
//   validate         parse + print effective config, exit (no network)
//   fetch-assets     download + verify pinned Nord assets, exit
import * as fs from "node:fs";
import * as path from "node:path";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash, randomBytes, type Hash } from "node:crypto";
import type { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { loadConfig, configSummary, pruneRootsFor, ConfigError,
  DEFAULT_ARCHIVE_EXCLUDES, ARTWORK_ARCHIVE_EXCLUDES } from "./config.js";
import { nextCronRun, zonedParts } from "./cron.js";
import { ensureAssets } from "./fetch-assets.js";
import { walkFiles, matchesArchiveExclude, isBenignSqliteQuickCheck,
  includeSharedDumpsForSource } from "./archive-db.js";

// Local structural types. The sibling modules do not export types yet
// (parallel conversion work); Config/Source derive from loadConfig's
// return type so they track config.ts automatically once it is typed.
type Config = ReturnType<typeof loadConfig>;
type Source = Config["backupSources"][number];
type CronSchedule = NonNullable<Config["backupSchedule"]>;
type RunStatus = "success" | "failure";
interface RunResult { ok: boolean; summary: string; }
interface RcloneResult {
  rc: number; output: string; stalled: boolean; lastStats: string;
}
interface BridgeRequestOptions {
  method?: string; body?: unknown; token?: string; timeoutMs?: number;
}
interface BridgeResponse { status: number; data: unknown; text: string; }
interface QuotaData { used?: number | null; available?: number | null; }
interface PruneResponse {
  pruned?: { path: string }[];
  trashAfter?: { size?: number | null };
}
interface ArchiveChunk { file: string; bytes: number; sha256: string; }
interface ScheduledJob {
  kind: string; cron: CronSchedule;
  run: () => Promise<boolean>; next?: Date;
}
// Boundary types for sibling functions whose untyped defaults
// (skipPath = null, credentials = null, log = () => {}) infer wrongly.
// Casts via unknown; drop them once those modules export real types.
interface WalkResult {
  files: string[]; truncated: boolean; unreadableDirs: number;
}
type WalkFilesFn = (root: string, predicate: (file: string) => boolean,
  options?: { cap?: number; skipPath?: (full: string) => boolean }) =>
  WalkResult;
interface LoginOptions {
  log?: (msg: string) => void;
  credentials?: Config["credentials"];
  replaceExisting?: boolean;
}
type RunLoginFn = (options?: LoginOptions) => Promise<void>;
type EnsureAssetsFn = (options: {
  webDir: string; baseUrl: string; log?: (msg: string) => void;
}) => Promise<{ downloaded: string[]; present: string[] }>;
const walkFilesTyped = walkFiles as unknown as WalkFilesFn;
const ensureAssetsTyped = ensureAssets as unknown as EnsureAssetsFn;

const ROOT_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)),
  "..", "..");
const CONFIG_DIR = process.env.NL_CONFIG_DIR || "/config";
const WEB_DIR = process.env.NL_WEB_DIR || path.join(CONFIG_DIR, "web");
const OPFS_DIR = process.env.NL_OPFS_ROOT || path.join(CONFIG_DIR, "opfs");
const LOG_DIR = path.join(CONFIG_DIR, "logs");
const BRIDGE_PORT = Number(process.env.NL_BRIDGE_PORT || 8787);
const BRIDGE_URL = `http://127.0.0.1:${BRIDGE_PORT}`;

const log = (obj: Record<string, unknown>): void => console.log(JSON.stringify(
  { ts: new Date().toISOString(), ...obj }));
const sleep = (ms: number): Promise<void> =>
  new Promise((r) => setTimeout(() => r(), ms));
const fmtBytes = (n: number | null | undefined): string => n == null ? "?" :
  n >= 1e12 ? (n / 1e12).toFixed(2) + " TB" :
  n >= 1e9 ? (n / 1e9).toFixed(2) + " GB" :
  n >= 1e6 ? (n / 1e6).toFixed(2) + " MB" :
  n >= 1e3 ? (n / 1e3).toFixed(1) + " kB" : n + " B";

let config: Config;
try {
  config = loadConfig();
} catch (e) {
  if (e instanceof ConfigError) {
    console.error(`configuration error: ${(e as Error).message}`);
    process.exit(2);
  }
  throw e;
}

// --- state layout ------------------------------------------------------------
function ensureDirs(): void {
  for (const d of [CONFIG_DIR, WEB_DIR, OPFS_DIR, LOG_DIR,
                   path.join(CONFIG_DIR, "prune-manifests")]) {
    fs.mkdirSync(d, { recursive: true, mode: 0o700 });
  }
}
const stateFiles = () => ({
  token: path.join(CONFIG_DIR, "nordlocker-token.json"),
  identity: path.join(CONFIG_DIR, "identity.json"),
  deviceKey: path.join(CONFIG_DIR, "device-key.json"),
});
const hasLoginState = () =>
  Object.values(stateFiles()).every((f) => fs.existsSync(f));

function bridgeToken(): string {
  if (config.bridgeToken) return config.bridgeToken;
  const file = path.join(CONFIG_DIR, "bridge-token.txt");
  if (fs.existsSync(file)) {
    const token = fs.readFileSync(file, "utf8").trim();
    if (token) return token;
  }
  const token = randomBytes(32).toString("hex");
  fs.writeFileSync(file, token + "\n", { mode: 0o600 });
  fs.chmodSync(file, 0o600);
  log({ event: "bridge-token-generated",
        note: "stored in /config/bridge-token.txt (mode 600)" });
  return token;
}

// rclone config for the internal bridge. vendor=nextcloud +
// nextcloud_chunk_size=0 are required (see README "How it works").
function writeRcloneConfig(token: string): string {
  const obscure = spawnSync("rclone", ["obscure", token],
    { encoding: "utf8" });
  if (obscure.status !== 0) {
    throw new Error("rclone binary not found or `rclone obscure` failed");
  }
  const file = path.join(CONFIG_DIR, "rclone.conf");
  const content = [
    "[nordlocker]",
    "type = webdav",
    `url = ${BRIDGE_URL}/dav/files/bridge`,
    "vendor = nextcloud",
    "user = bridge",
    `pass = ${obscure.stdout.trim()}`,
    "nextcloud_chunk_size = 0",
    "",
  ].join("\n");
  fs.writeFileSync(file, content, { mode: 0o600 });
  fs.chmodSync(file, 0o600);
  return file;
}

// --- bridge lifecycle ---------------------------------------------------------
let bridgeProc: ChildProcess | null = null;
let bridgeRestarts = 0;
let lastBridgeExitCode: number | null = null;
let shuttingDown = false;
const bridgeLockFile = path.join(CONFIG_DIR, ".bridge-running");
let bridgeLockTimer: NodeJS.Timeout | null = null;

function writeBridgeLock(): void {
  try {
    fs.writeFileSync(bridgeLockFile, JSON.stringify(
      { pid: process.pid, ts: Date.now() }), { mode: 0o600 });
  } catch {}
}
function startBridgeLockHeartbeat(): void {
  writeBridgeLock();
  bridgeLockTimer = setInterval(writeBridgeLock, 30000);
  bridgeLockTimer.unref?.();
}
function clearBridgeLock(): void {
  if (bridgeLockTimer) clearInterval(bridgeLockTimer);
  try { fs.rmSync(bridgeLockFile, { force: true }); } catch {}
}
// True if another process (the serve container) has a live bridge session.
// Login must refuse then: two sessions sharing token state race on renewal.
export function bridgeSessionActive(): boolean {
  try {
    const lock = JSON.parse(fs.readFileSync(bridgeLockFile, "utf8")) as
      { pid: number; ts: number };
    return Date.now() - lock.ts < 90000 && lock.pid !== process.pid;
  } catch { return false; }
}

function bridgeEnv(token: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    NL_CONFIG_DIR: CONFIG_DIR,
    NL_WEB_DIR: WEB_DIR,
    NL_OPFS_ROOT: OPFS_DIR,
    NL_HOME: CONFIG_DIR,
    NL_BRIDGE_HOST: "127.0.0.1",
    NL_BRIDGE_PORT: String(BRIDGE_PORT),
    NL_BRIDGE_ROOT: config.remoteRoot ? `/${config.remoteRoot}` : "/",
    NL_BRIDGE_TOKEN: token,
    NL_BRIDGE_MAX_CONCURRENT: String(config.bridgeMaxConcurrent),
    NL_BRIDGE_VERSIONING: config.versioning ? "1" : "0",
    NL_BRIDGE_META_FILE: path.join(CONFIG_DIR, "bridge-meta.json"),
    NL_BRIDGE_MANIFEST_DIR: path.join(CONFIG_DIR, "prune-manifests"),
    NL_PRUNE_ROOTS: pruneRootsFor(config).join(","),
    NL_THREADS: String(config.nlThreads),
    TZ: config.tz,
  };
}

async function bridgeRequest(urlPath: string,
    { method = "GET", body = null, token,
      timeoutMs = 30000 }: BridgeRequestOptions = {}):
    Promise<BridgeResponse> {
  const res = await fetch(`${BRIDGE_URL}${urlPath}`, {
    method,
    headers: {
      Authorization: "Basic " +
        Buffer.from(`bridge:${token}`).toString("base64"),
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : null,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  let data: unknown = null;
  try { data = JSON.parse(text); } catch {}
  return { status: res.status, data, text };
}

async function bridgeHealthy(token: string): Promise<boolean> {
  try {
    const r = await bridgeRequest("/__health", { token, timeoutMs: 5000 });
    return r.status === 200;
  } catch { return false; }
}

function spawnBridge(token: string) {
  // Clear stale Web Locks from a previous bridge instance: a wedged or
  // killed bridge can leave lock dirs that block NLCore unlock.
  try {
    fs.rmSync(path.join(OPFS_DIR, ".web-locks"),
      { recursive: true, force: true });
  } catch {}
  const proc = spawn("node", [path.join(ROOT_DIR, "dist", "bridge", "server.js")], {
    env: bridgeEnv(token),
    stdio: ["ignore", "pipe", "pipe"],
  });
  bridgeProc = proc;
  const forward = (stream: Readable): void => {
    let buf = "";
    stream.on("data", (d: Buffer) => {
      buf += d;
      const lines = buf.split("\n");
      buf = lines.pop() ?? "";
      for (const line of lines) if (line.trim()) console.log(line);
    });
  };
  forward(proc.stdout);
  forward(proc.stderr);
  proc.on("exit", (code, signal) => {
    if (bridgeProc === proc) bridgeProc = null;
    lastBridgeExitCode = code;
    log({ event: "bridge-exit", code, signal });
  });
  return proc;
}

async function waitBridgeHealthy(token: string,
    timeoutMs = 180000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await bridgeHealthy(token)) return true;
    if (!bridgeProc) return false; // exited during startup
    await sleep(2000);
  }
  return false;
}

async function startBridge(token: string): Promise<void> {
  spawnBridge(token);
  startBridgeLockHeartbeat();
  if (!await waitBridgeHealthy(token)) {
    throw new Error(
      "bridge did not become healthy (see bridge logs above). Common " +
      "causes: expired login state (re-run login), pinned-asset canary " +
      "refusal, or no network route to NordLocker.");
  }
  log({ event: "bridge-ready", url: BRIDGE_URL,
        root: config.remoteRoot || "(whole vault)",
        versioning: config.versioning, pruneRoots: pruneRootsFor(config) });
}

async function stopBridge(): Promise<void> {
  clearBridgeLock();
  if (!bridgeProc) return;
  const proc = bridgeProc;
  bridgeProc = null;
  proc.kill("SIGTERM");
  await Promise.race([
    new Promise<void>((r) => proc.once("exit", () => r())),
    sleep(15000).then(() => { try { proc.kill("SIGKILL"); } catch {} }),
  ]);
}

async function restartBridge(token: string,
    reason: string): Promise<void> {
  bridgeRestarts++;
  log({ event: "bridge-restart", reason, count: bridgeRestarts });
  await stopBridge();
  await sleep(2000);
  await startBridge(token);
}

// Ensure a bridge is available for a one-shot mode. Reuses the serve
// container's bridge when exec'd into it; otherwise starts a temporary one.
// Returns true if we started it (caller must stop it).
async function ensureBridge(token: string): Promise<boolean> {
  if (await bridgeHealthy(token)) {
    log({ event: "bridge-reused", note: "using already-running bridge" });
    return false;
  }
  if (bridgeSessionActive()) {
    throw new Error(
      "another nordlocker-backup process holds the bridge session but " +
      "is not answering health checks. Wait for it, or stop the main " +
      "container first. Never run two sessions on the same /config.");
  }
  await startBridge(token);
  return true;
}

// --- run lock (one backup/archive/check at a time, across exec + scheduler) --
const runLockFile = path.join(CONFIG_DIR, ".backup-running");
function acquireRunLock(kind: string): () => void {
  try {
    const fd = fs.openSync(runLockFile, "wx", 0o600);
    fs.writeSync(fd, JSON.stringify(
      { pid: process.pid, kind, ts: Date.now() }));
    fs.closeSync(fd);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    let stale = false;
    try {
      const lock = JSON.parse(fs.readFileSync(runLockFile, "utf8")) as
        { pid: number; kind: string; ts: number };
      stale = Date.now() - lock.ts > 10 * 60 * 1000;
      if (!stale) {
        throw new Error(
          `another ${lock.kind} run is in progress (pid ${lock.pid}, ` +
          `started ${new Date(lock.ts).toISOString()}); skipping`);
      }
    } catch (err) {
      if ((err as Error).message.includes("in progress")) throw err;
      stale = true;
    }
    if (stale) {
      log({ event: "run-lock-stale", note: "breaking stale backup lock" });
      fs.rmSync(runLockFile, { force: true });
      return acquireRunLock(kind);
    }
  }
  const timer = setInterval(() => {
    try {
      const lock = JSON.parse(fs.readFileSync(runLockFile, "utf8")) as
        { pid: number; kind: string; ts: number };
      lock.ts = Date.now();
      fs.writeFileSync(runLockFile, JSON.stringify(lock), { mode: 0o600 });
    } catch {}
  }, 60000);
  timer.unref?.();
  return () => {
    clearInterval(timer);
    try { fs.rmSync(runLockFile, { force: true }); } catch {}
  };
}

// --- notifications -------------------------------------------------------------
async function notify(kind: string, status: RunStatus, summary: string,
    extra: Record<string, unknown> = {}): Promise<void> {
  const wanted = status === "success" ? config.notifyOnSuccess
    : config.notifyOnFailure;
  log({ event: "run-finished", kind, status, summary, ...extra });
  if (!config.notifyWebhookUrl || !wanted) return;
  try {
    const res = await fetch(config.notifyWebhookUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(config.notifyWebhookAuth
          ? { Authorization: config.notifyWebhookAuth } : {}),
      },
      body: JSON.stringify({
        event: "nordlocker-backup", kind, status, summary,
        ts: new Date().toISOString(), ...extra,
      }),
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) {
      log({ event: "notify-error", status: res.status });
    }
  } catch (e) {
    log({ event: "notify-error", error: String((e as Error).message).slice(0, 200) });
  }
}

function recordLastRun(kind: string, status: RunStatus, summary: string,
    startedAt: string): void {
  try {
    fs.writeFileSync(path.join(CONFIG_DIR, `last-${kind}.json`),
      JSON.stringify({ kind, status, summary, startedAt,
        finishedAt: new Date().toISOString() }, null, 2),
      { mode: 0o600 });
  } catch {}
}

// --- rclone runner with stall detection + 409 classification -------------------
// 409 "destination exists" is not a failure: the file is already in the
// vault (e.g. uploaded by an earlier wedged run). Such paths are queued in
// /config/recheck-queue.txt and verified by the next successful check.
function classifyRcloneOutput(text: string):
    { conflicts: string[]; otherErrors: number } {
  const conflicts: string[] = [];
  let otherErrors = 0;
  for (const line of text.split("\n")) {
    if (!line.includes(" ERROR :")) continue;
    const m = line.match(/ERROR : (.*): Failed to copy:.*409 Conflict/);
    if (m) conflicts.push(m[1]);
    else if (!/Attempt \d+\/\d+ failed/.test(line)) otherErrors++;
  }
  return { conflicts: [...new Set(conflicts)], otherErrors };
}
function queueRecheck(paths: string[]): void {
  if (!paths.length) return;
  const file = path.join(CONFIG_DIR, "recheck-queue.txt");
  let existing: string[] = [];
  try { existing = fs.readFileSync(file, "utf8").split("\n").filter(Boolean); }
  catch {}
  const merged = [...new Set([...existing, ...paths])].sort();
  fs.writeFileSync(file, merged.join("\n") + "\n", { mode: 0o600 });
}
function recheckQueueCount(): number {
  try {
    return fs.readFileSync(path.join(CONFIG_DIR, "recheck-queue.txt"), "utf8")
      .split("\n").filter(Boolean).length;
  } catch { return 0; }
}

const SIZE_UNITS: Record<string, number> = { B: 1, KiB: 1024, MiB: 1024 ** 2, GiB: 1024 ** 3,
                     TiB: 1024 ** 4 };
function parseTransferred(line: string): number | null {
  const m = line.match(/Transferred:\s+([\d.]+)\s*(B|KiB|MiB|GiB|TiB)\s*\//);
  return m ? Number(m[1]) * SIZE_UNITS[m[2]] : null;
}

// Run rclone, streaming output to the container log and a per-run log file.
// If transferred bytes do not advance for stallTimeoutSec, kill rclone and
// report stalled=true so the caller can restart the bridge and resume
// (copy skips already-uploaded files via sidecar meta).
function runRclone(args: string[],
    { logFile, stallTimeoutSec = 0 }:
    { logFile?: string; stallTimeoutSec?: number } = {}):
    Promise<RcloneResult> {
  return new Promise<RcloneResult>((resolve) => {
    const proc = spawn("rclone", args, {
      env: { ...process.env, RCLONE_CONFIG: path.join(CONFIG_DIR, "rclone.conf") },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    let lastProgress = -1;
    let lastChange = Date.now();
    let stalled = false;
    let lastStats = "";
    const onData = (d: Buffer): void => {
      const text = d.toString();
      output += text;
      if (logFile) { try { fs.appendFileSync(logFile, text); } catch {} }
      for (const line of text.split("\n")) {
        if (!line.trim()) continue;
        console.log(line);
        const transferred = parseTransferred(line);
        if (transferred !== null) {
          lastStats = line.trim().slice(0, 200);
          if (transferred !== lastProgress) {
            lastProgress = transferred;
            lastChange = Date.now();
          }
        }
      }
    };
    proc.stdout.on("data", onData);
    proc.stderr.on("data", onData);
    const watchdog = stallTimeoutSec > 0 ? setInterval(() => {
      if (Date.now() - lastChange >= stallTimeoutSec * 1000) {
        stalled = true;
        log({ event: "rclone-stalled",
              note: `no byte progress for ${stallTimeoutSec}s; ` +
                    "killing rclone, bridge will restart and copy resume" });
        proc.kill("SIGKILL");
      }
    }, 10000) : null;
    proc.on("error", (e) => {
      if (watchdog) clearInterval(watchdog);
      resolve({ rc: 127, output: output + String((e as Error).message),
                stalled, lastStats });
    });
    proc.on("close", (code) => {
      if (watchdog) clearInterval(watchdog);
      resolve({ rc: code ?? 1, output, stalled, lastStats });
    });
  });
}

function rcloneBaseArgs(): string[] {
  return [
    "--transfers", String(config.rcloneTransfers),
    "--checkers", String(config.rcloneCheckers),
    "--retries", String(config.rcloneRetries),
    "--retries-sleep", "30s",
    "--low-level-retries", "10",
    "--stats", "60s", "--stats-one-line",
    ...config.rcloneExtraArgs,
  ];
}

// Copy one source with stall recovery: on wedge, restart bridge, resume.
// Returns {ok, summary}.
async function copySource(token: string,
    { local, remote, excludes = [] }: Source,
    { dryRun, logFile }: { dryRun: boolean; logFile: string }):
    Promise<RunResult> {
  const dest = `nordlocker:${remote}`;
  let stalls = 0;
  while (true) {
    const args = ["copy", local, dest, ...rcloneBaseArgs(),
                  ...excludes.flatMap((p) => ["--exclude", p]),
                  ...(dryRun ? ["--dry-run"] : [])];
    log({ event: "copy-start", local, remote, dryRun, attempt: stalls + 1 });
    const result = await runRclone(args,
      { logFile, stallTimeoutSec: dryRun ? 0 : config.stallTimeoutSec });
    if (result.stalled) {
      stalls++;
      if (stalls > config.stallRetries) {
        return { ok: false,
          summary: `${local} -> ${remote}: stalled ${stalls} times, giving up` };
      }
      await notify("backup", "failure",
        `copy stalled (no progress ${config.stallTimeoutSec}s), ` +
        `restarting bridge and resuming (stall ${stalls}/${config.stallRetries})`,
        { local, remote });
      await restartBridge(token, "rclone stall");
      continue;
    }
    const { conflicts, otherErrors } = classifyRcloneOutput(result.output);
    if (conflicts.length) queueRecheck(conflicts);
    if (result.rc === 0 || (conflicts.length && otherErrors === 0)) {
      return { ok: true,
        summary: `${local} -> ${remote}: ok` +
          (conflicts.length
            ? ` (${conflicts.length} pre-existing file(s) queued for re-check)`
            : "") +
          (result.lastStats ? ` | ${result.lastStats}` : "") };
    }
    return { ok: false,
      summary: `${local} -> ${remote}: rclone rc=${result.rc}` +
        (conflicts.length ? `, ${conflicts.length} conflict(s) queued` : "") +
        (result.lastStats ? ` | ${result.lastStats}` : "") };
  }
}

async function checkSources(sources: Source[], logFile: string):
    Promise<{ ok: boolean; summaries: string[] }> {
  const summaries: string[] = [];
  for (const { local, remote, excludes = [] } of sources) {
    log({ event: "check-start", local, remote });
    const result = await runRclone(
      ["check", local, `nordlocker:${remote}`, "--one-way",
       "--checkers", String(config.rcloneCheckers),
       ...config.rcloneExtraArgs,
       ...excludes.flatMap((p) => ["--exclude", p])],
      { logFile });
    summaries.push(result.rc === 0
      ? `check ${remote}: ok`
      : `check ${remote}: FAILED rc=${result.rc} (differences or errors)`);
    if (result.rc !== 0) return { ok: false, summaries };
  }
  // Full check passed: queued 409 paths are verified present. A scoped
  // check must not clear paths belonging to sources it did not verify.
  const queued = sources.length === config.backupSources.length
    ? recheckQueueCount() : 0;
  if (queued) {
    fs.writeFileSync(path.join(CONFIG_DIR, "recheck-queue.txt"), "",
      { mode: 0o600 });
    summaries.push(`re-check queue cleared (${queued} file(s) verified)`);
  }
  return { ok: true, summaries };
}

async function quotaSummary(token: string): Promise<string> {
  try {
    const r = await bridgeRequest("/__quota", { token });
    const data = r.data as QuotaData | null;
    if (r.status === 200 && data) {
      return `quota used ${fmtBytes(data.used)}, ` +
             `available ${fmtBytes(data.available)}`;
    }
  } catch {}
  return "quota unavailable";
}

// --- dated archives --------------------------------------------------------------
// Each ARCHIVE_SOURCES entry becomes a dated set:
//   nordlocker:<remote>/<YYYY-MM-DD>/chunk-000... + manifest.json (last)
// Archive = tar | zstd -3, split into ARCHIVE_CHUNK_SIZE chunks staged under
// ARCHIVE_STAGING_DIR (mode 700/600; archives may contain secrets). The
// manifest (chunk names/sizes/SHA-256) is uploaded LAST: its presence marks
// a complete set, and a same-date re-run with a manifest present is a no-op.
// Verification: remote listing vs manifest, plus the last chunk downloaded
// back single-stream and SHA-256 checked, before staging is removed.
// DB consistency: SQLite online .backup + optional Postgres pg_dump +
// optional pre-archive hook (prepareDbDumps below). Everything else is
// tarred while running: config files may be seconds inconsistent with each
// other, never torn mid-file in a way that matters for restore.
function dateStamp(): string {
  const p = zonedParts(new Date(), config.tz);
  const pad = (n: number): string => String(n).padStart(2, "0");
  return `${p.year}-${pad(p.month)}-${pad(p.day)}`;
}

async function remoteExists(remotePath: string): Promise<boolean> {
  const result = await runRclone(
    ["lsf", `nordlocker:${remotePath}`], {});
  return result.rc === 0 && result.output.trim().length > 0;
}

function archiveExcludePatterns(sourceExcludes: string[] = [],
    extraExcludes: string[] = []): string[] {
  return [
    ...(config.archiveDefaultExcludes ? DEFAULT_ARCHIVE_EXCLUDES : []),
    ...(config.archiveExcludeArtwork ? ARTWORK_ARCHIVE_EXCLUDES : []),
    ...config.archiveExcludes,
    ...sourceExcludes,
    ...extraExcludes,
  ];
}

function stageArchive({ local, stagingDir, sourceExcludes = [],
    extraExcludes = [], dumpsRoot = null }: {
  local: string; stagingDir: string; sourceExcludes?: string[];
  extraExcludes?: string[]; dumpsRoot?: string | null;
}): Promise<ArchiveChunk[]> {
  return new Promise<ArchiveChunk[]>((resolve, reject) => {
    fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    const parent = path.dirname(local);
    const base = path.basename(local);
    const excludes = archiveExcludePatterns(sourceExcludes, extraExcludes);
    const tarArgs = ["-cf", "-",
      ...excludes.flatMap((p) => ["--exclude", p]),
      "-C", parent, base,
      // Staged DB dumps / hook output merge in as <base>/_db-dumps/...
      ...(dumpsRoot ? ["-C", dumpsRoot, base] : [])];
    const tar = spawn("tar", tarArgs, { stdio: ["ignore", "pipe", "pipe"] });
    const zstd = spawn("zstd", ["-3", "-c", "-q"],
      { stdio: ["pipe", "pipe", "pipe"] });
    let tarErr = "", zstdErr = "";
    tar.stderr.on("data", (d: Buffer) => { tarErr += d; });
    zstd.stderr.on("data", (d: Buffer) => { zstdErr += d; });
    tar.stdout.pipe(zstd.stdin);
    const chunks: ArchiveChunk[] = [];
    let chunkIndex = 0, currentSize = 0;
    let current: { name: string; file: string; fd: number } | null = null;
    let currentHash: Hash | null = null;
    const openChunk = () => {
      const name = `chunk-${String(chunkIndex++).padStart(3, "0")}`;
      const file = path.join(stagingDir, name);
      current = { name, file, fd: fs.openSync(file, "w", 0o600) };
      currentHash = createHash("sha256");
      currentSize = 0;
    };
    const closeChunk = () => {
      if (!current) return;
      fs.fsyncSync(current.fd);
      fs.closeSync(current.fd);
      fs.chmodSync(current.file, 0o600);
      chunks.push({ file: current.name, bytes: currentSize,
                    sha256: (currentHash as Hash).digest("hex") });
      current = null;
    };
    openChunk();
    zstd.stdout.on("data", (data: Buffer) => {
      let offset = 0;
      while (offset < data.length) {
        const room = config.archiveChunkSize - currentSize;
        const take = Math.min(room, data.length - offset);
        const slice = data.subarray(offset, offset + take);
        fs.writeSync((current as { fd: number }).fd, slice);
        (currentHash as Hash).update(slice);
        currentSize += take;
        offset += take;
        if (currentSize >= config.archiveChunkSize) {
          closeChunk();
          if (offset < data.length) openChunk();
        }
      }
    });
    let tarCode: number | null = null, zstdCode: number | null = null;
    const maybeDone = (): void => {
      const tc = tarCode, zc = zstdCode;
      if (tc === null || zc === null) return;
      closeChunk();
      // tar exit 1 = files changed while reading (common for live appdata);
      // the archive is still usable. Exit >=2 is a real failure.
      if (tc >= 2) {
        return reject(new Error(
          `tar failed rc=${tc}: ${tarErr.slice(0, 300)}`));
      }
      if (zc !== 0) {
        return reject(new Error(
          `zstd failed rc=${zc}: ${zstdErr.slice(0, 300)}`));
      }
      if (tc === 1) {
        log({ event: "archive-tar-warning",
              note: "some files changed while being archived (tar rc=1)" });
      }
      resolve(chunks);
    };
    tar.on("error", reject);
    zstd.on("error", reject);
    tar.on("close", (c) => { tarCode = c; zstd.stdin.end(); maybeDone(); });
    zstd.on("close", (c) => { zstdCode = c; maybeDone(); });
  });
}


// --- archive DB consistency -----------------------------------------------------
// SQLite: online .backup (read-only source) for every *.db/*.sqlite* in the
// archive source, quick_check on the staged copy, live db/-wal/-shm/-journal
// excluded from the tar so no torn copy is archived. Staged copies land in
// <base>/_db-dumps/<relative path> inside the archive.
// Postgres: pg_dump -Fc over the network per POSTGRES_DUMPS (no docker.sock
// required or wanted). PRE_ARCHIVE_HOOK: optional user executable in /config
// run before staging; files it writes to $ARCHIVE_HOOK_OUTPUT_DIR are
// included as <base>/_db-dumps/_hook-output/.
function prepareDbDumps({ local, remote, stagingDir, sourceExcludes = [],
    includeSharedDumps = true }: {
  local: string; remote: string; stagingDir: string;
  sourceExcludes?: string[]; includeSharedDumps?: boolean;
}): { extraExcludes: string[]; dumpsRoot: string | null; notes: string[] } {
  const base = path.basename(local);
  const dumpsRoot = stagingDir + "-dumps"; // sibling: never uploaded raw
  const dumpsDir = path.join(dumpsRoot, base, "_db-dumps");
  const extraExcludes: string[] = [];
  const notes: string[] = [];
  let used = false;
  const fail = (msg: string): void => {
    if (config.archiveSqliteStrict) throw new Error(msg);
    log({ event: "archive-db-warning", warning: msg });
    notes.push(`warning: ${msg}`);
  };

  if (config.archiveSqliteBackup) {
    const excludePatterns = archiveExcludePatterns(sourceExcludes);
    const discovery = walkFilesTyped(local,
      (f: string) => /\.(db|sqlite|sqlite3)$/i.test(f),
      { skipPath: (full: string) => matchesArchiveExclude(
          `${base}/${path.relative(local, full)}`, excludePatterns) });
    const dbFiles = discovery.files;
    if (discovery.truncated) {
      fail(`SQLite discovery exceeded the matched-file cap in ${local}; ` +
           "archive would miss databases");
    }
    if (discovery.unreadableDirs) {
      const warning = `SQLite discovery skipped ` +
        `${discovery.unreadableDirs} unreadable director` +
        `${discovery.unreadableDirs === 1 ? "y" : "ies"} in ${local}`;
      log({ event: "archive-db-warning", warning });
      notes.push(`warning: ${warning}`);
    }
    if (dbFiles.length) {
      const probe = spawnSync("sqlite3", ["--version"], { encoding: "utf8" });
      if (probe.status !== 0) {
        fail("sqlite3 binary missing; live SQLite files will be archived " +
             "as-is (possibly torn)");
      } else {
        let sqliteOk = 0;
        for (const dbFile of dbFiles) {
          const rel = path.relative(local, dbFile);
          const dest = path.join(dumpsDir, rel);
          fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 });
          const uri = `file:${dbFile}?mode=ro`;
          const backup = spawnSync("sqlite3",
            [uri, `.backup '${dest.replace(/'/g, "''")}'`],
            { encoding: "utf8", timeout: 3600000 });
          let destBytes = 0;
          try { destBytes = fs.statSync(dest).size; } catch {}
          if (backup.status !== 0 || destBytes === 0) {
            fail(`sqlite .backup failed for ${rel}: ` +
                 String(backup.stderr || backup.stdout || "").slice(0, 200));
            continue;
          }
          const check = spawnSync("sqlite3",
            [`file:${dest}?mode=ro`, "PRAGMA quick_check;"],
            { encoding: "utf8", timeout: 600000 });
          const checkOutput = `${check.stdout || ""}\n${check.stderr || ""}`
            .trim();
          if (check.status !== 0 || check.stdout.trim() !== "ok") {
            if (isBenignSqliteQuickCheck(checkOutput)) {
              // Plex custom collation/tokenizer: .backup produced a
              // non-empty consistent copy; stock sqlite3 simply cannot
              // evaluate those objects in quick_check.
              const warning = `sqlite quick_check warning for ${rel}: ` +
                checkOutput.split("\n")[0].slice(0, 200);
              log({ event: "archive-db-warning", warning });
              notes.push(`warning: ${warning}`);
            } else {
              fail(`sqlite quick_check failed for ${rel}: ` +
                   checkOutput.slice(0, 200));
              continue;
            }
          }
          try { fs.chmodSync(dest, 0o600); } catch {}
          used = true;
          sqliteOk++;
          for (const suffix of ["", "-wal", "-shm", "-journal"]) {
            extraExcludes.push(`${base}/${rel}${suffix}`);
          }
        }
        if (sqliteOk) {
          notes.push(`${sqliteOk} SQLite db(s) backed up online`);
        }
      }
    }
  }

  for (const dump of includeSharedDumps ? config.postgresDumps : []) {
    fs.mkdirSync(dumpsDir, { recursive: true, mode: 0o700 });
    const dest = path.join(dumpsDir, `postgres-${dump.name}.dump`);
    const env: NodeJS.ProcessEnv = { ...process.env };
    if (dump.passwordFile) {
      env.PGPASSWORD = fs.readFileSync(dump.passwordFile, "utf8")
        .replace(/\r?\n$/, "");
    } else if (config.postgresPassword) {
      env.PGPASSWORD = config.postgresPassword;
    }
    const args = ["-h", dump.host, "-p", String(dump.port),
      "-U", dump.user, "-d", dump.database, "-Fc", "-f", dest];
    const result = spawnSync("pg_dump", args,
      { encoding: "utf8", env, timeout: 3600000 });
    let dumpBytes = 0;
    try { dumpBytes = fs.statSync(dest).size; } catch {}
    if (result.status !== 0 || dumpBytes === 0) {
      fail(`pg_dump failed for ${dump.name}: ` +
           String(result.stderr || "").slice(0, 300));
      continue;
    }
    try { fs.chmodSync(dest, 0o600); } catch {}
    used = true;
    notes.push(`postgres dump ${dump.name} ok`);
    if (config.postgresDumpGlobals) {
      const globals = path.join(dumpsDir, `postgres-${dump.name}-globals.sql`);
      const g = spawnSync("pg_dumpall",
        ["-h", dump.host, "-p", String(dump.port), "-U", dump.user,
         "--globals-only", "-f", globals],
        { encoding: "utf8", env, timeout: 600000 });
      if (g.status !== 0) {
        log({ event: "archive-db-warning",
              warning: `pg_dumpall --globals-only failed for ${dump.name} ` +
                       "(needs superuser); continuing without globals" });
      } else {
        try { fs.chmodSync(globals, 0o600); } catch {}
      }
    }
  }

  if (includeSharedDumps && config.preArchiveHook) {
    const hookOut = path.join(dumpsDir, "_hook-output");
    fs.mkdirSync(hookOut, { recursive: true, mode: 0o700 });
    const result = spawnSync(config.preArchiveHook, [], {
      encoding: "utf8", timeout: 3600000,
      env: { ...process.env, ARCHIVE_LOCAL: local, ARCHIVE_REMOTE: remote,
             ARCHIVE_DATE: dateStamp(), ARCHIVE_HOOK_OUTPUT_DIR: hookOut },
    });
    if (result.stdout) console.log(result.stdout.trim());
    if (result.status !== 0) {
      throw new Error(`PRE_ARCHIVE_HOOK failed rc=${result.status}: ` +
        String(result.stderr || "").slice(0, 300));
    }
    used = true;
    notes.push("pre-archive hook ok");
  }

  return { extraExcludes, dumpsRoot: used ? dumpsRoot : null, notes };
}

async function archiveSource(token: string,
    { local, remote, excludes = [] }: Source,
    { logFile, includeSharedDumps = true }:
    { logFile: string; includeSharedDumps?: boolean }):
    Promise<RunResult & { stagingDir?: string }> {
  const date = dateStamp();
  const setRemote = `${remote}/${date}`;
  if (await remoteExists(`${setRemote}/manifest.json`)) {
    return { ok: true,
      summary: `archive ${setRemote}: manifest already present, skipping` };
  }
  const stagingDir = path.join(config.archiveStagingDir,
    `${remote.replace(/\//g, "_")}-${date}`);
  if (stagingDir === local || stagingDir.startsWith(local + "/")) {
    throw new Error(
      `ARCHIVE_STAGING_DIR (${config.archiveStagingDir}) is inside archive ` +
      `source ${local}; staging must live outside the archived tree`);
  }
  log({ event: "archive-start", local, remote: setRemote, stagingDir });
  fs.mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
  const dumps = prepareDbDumps({ local, remote, stagingDir,
    sourceExcludes: excludes, includeSharedDumps });
  for (const note of dumps.notes) log({ event: "archive-db", note });
  let chunks: ArchiveChunk[];
  try {
    chunks = await stageArchive({ local, stagingDir,
      sourceExcludes: excludes,
      extraExcludes: dumps.extraExcludes, dumpsRoot: dumps.dumpsRoot });
  } finally {
    if (dumps.dumpsRoot) {
      fs.rmSync(dumps.dumpsRoot, { recursive: true, force: true });
    }
  }
  const manifest = {
    set: remote, date, created: new Date().toISOString(), source: local,
    format: "tar.zst split into chunks; concatenate chunk-* in order, " +
            "then decompress with zstd -d and untar",
    chunks,
    dbNotes: dumps.notes,
    totalBytes: chunks.reduce((a, c) => a + c.bytes, 0),
  };
  const manifestFile = path.join(stagingDir, "manifest.json");
  fs.writeFileSync(manifestFile, JSON.stringify(manifest, null, 2),
    { mode: 0o600 });

  // Upload chunks first, manifest last. Existing chunks from a partial
  // earlier run 409 (no overwrite) and are treated as already-uploaded.
  let result = await runRclone(
    ["copy", stagingDir, `nordlocker:${setRemote}`,
     "--exclude", "manifest.json", "--exclude", "_dumps/**",
     ...rcloneBaseArgs()],
    { logFile, stallTimeoutSec: config.stallTimeoutSec });
  let { conflicts, otherErrors } = classifyRcloneOutput(result.output);
  if (result.stalled) {
    return { ok: false, stagingDir,
      summary: `archive ${setRemote}: upload stalled; staging kept at ` +
               `${stagingDir}, re-run to resume` };
  }
  if (result.rc !== 0 && !(conflicts.length && otherErrors === 0)) {
    return { ok: false, stagingDir,
      summary: `archive ${setRemote}: chunk upload rc=${result.rc}; ` +
               `staging kept at ${stagingDir}` };
  }
  result = await runRclone(
    ["copyto", manifestFile, `nordlocker:${setRemote}/manifest.json`,
     ...rcloneBaseArgs()],
    { logFile });
  ({ conflicts, otherErrors } = classifyRcloneOutput(result.output));
  if (result.rc !== 0 && !(conflicts.length && otherErrors === 0)) {
    return { ok: false, stagingDir,
      summary: `archive ${setRemote}: manifest upload rc=${result.rc}` };
  }

  // Verify: remote listing names+sizes match manifest; last chunk
  // downloaded back (single stream) and SHA-256 checked.
  const listing = await runRclone(
    ["lsf", "--format", "ps", "--separator", " ", `nordlocker:${setRemote}`],
    {});
  const remoteFiles = new Map(listing.output.trim().split("\n")
    .filter(Boolean).map((line): [string, number] => {
      const idx = line.lastIndexOf(" ");
      return [line.slice(0, idx), Number(line.slice(idx + 1))];
    }));
  for (const chunk of chunks) {
    if (remoteFiles.get(chunk.file) !== chunk.bytes) {
      return { ok: false, stagingDir,
        summary: `archive ${setRemote}: verify failed for ${chunk.file} ` +
                 `(remote size ${remoteFiles.get(chunk.file)}, ` +
                 `expected ${chunk.bytes}); staging kept` };
    }
  }
  const last = chunks.at(-1) as ArchiveChunk;
  const verifyFile = path.join(stagingDir, ".verify-download");
  const dl = await runRclone(
    ["copyto", `nordlocker:${setRemote}/${last.file}`, verifyFile,
     "--multi-thread-streams", "1"],
    { logFile });
  if (dl.rc !== 0) {
    return { ok: false, stagingDir,
      summary: `archive ${setRemote}: verify download rc=${dl.rc}` };
  }
  const hash = createHash("sha256")
    .update(fs.readFileSync(verifyFile)).digest("hex");
  if (hash !== last.sha256) {
    return { ok: false, stagingDir,
      summary: `archive ${setRemote}: verify SHA-256 mismatch on ${last.file}` };
  }
  fs.rmSync(stagingDir, { recursive: true, force: true });
  return { ok: true,
    summary: `archive ${setRemote}: ok (${chunks.length} chunk(s), ` +
             `${fmtBytes(manifest.totalBytes)}, verified)` };
}

async function runPrune(token: string,
    { dryRun }: { dryRun: boolean }): Promise<string> {
  const roots = pruneRootsFor(config);
  if (!roots.length) {
    throw new Error(
      "prune is not enabled (requires PRUNE_ENABLED=1, ARCHIVE_SOURCES, " +
      "and ARCHIVE_RETENTION_KEEP >= 1)");
  }
  const r = await bridgeRequest("/__prune-dated-sets", {
    method: "POST", token, timeoutMs: 3600000,
    body: { keepLatest: config.retentionKeep, dryRun },
  });
  if (r.status !== 200) {
    throw new Error(`prune failed HTTP ${r.status}: ${r.text.slice(0, 300)}`);
  }
  const data = r.data as PruneResponse;
  const pruned = (data.pruned || []).map((p) => p.path).join(", ") || "none";
  return `prune ${dryRun ? "(dry-run) " : ""}keepLatest=` +
    `${config.retentionKeep}: ${dryRun ? "would prune" : "pruned"} ${pruned}; ` +
    `trash ${fmtBytes(data.trashAfter?.size)} ` +
    `(counts against quota until 30-day expiry)`;
}

// --- backup / archive / check runs ----------------------------------------------
async function runBackup(token: string,
    { dryRun = false, includeArchive = false,
      sources = config.backupSources }:
    { dryRun?: boolean; includeArchive?: boolean; sources?: Source[] } = {}):
    Promise<boolean> {
  const startedAt = new Date().toISOString();
  const release = acquireRunLock("backup");
  const logFile = path.join(LOG_DIR,
    `backup-${dateStamp()}.log`);
  const summaries: string[] = [];
  let ok = true;
  try {
    if (!sources.length && !includeArchive) {
      throw new Error("BACKUP_SOURCES is not set; nothing to back up");
    }
    for (const source of sources) {
      if (!fs.existsSync(source.local)) {
        ok = false;
        summaries.push(`${source.local}: source mount missing, skipped`);
        continue;
      }
      const result = await copySource(token, source, { dryRun, logFile });
      summaries.push(result.summary);
      if (!result.ok) { ok = false; break; }
    }
    if (ok && config.backupCheck && !dryRun) {
      const check = await checkSources(sources, logFile);
      summaries.push(...check.summaries);
      ok = check.ok;
    }
    if (ok && includeArchive && config.archiveSources.length && !dryRun) {
      const archive = await runArchiveInner(token, logFile);
      summaries.push(...archive.summaries);
      ok = archive.ok;
    }
  } catch (e) {
    ok = false;
    summaries.push(String((e as Error).message).slice(0, 500));
  } finally {
    release();
  }
  const summary = summaries.join("; ") +
    (dryRun ? "" : `; ${await quotaSummary(token)}`);
  if (!dryRun) {
    recordLastRun("backup", ok ? "success" : "failure", summary, startedAt);
    await notify("backup", ok ? "success" : "failure", summary);
  }
  else log({ event: "backup-dry-run", ok, summary });
  return ok;
}

async function runArchiveInner(token: string, logFile: string):
    Promise<{ ok: boolean; summaries: string[] }> {
  const summaries: string[] = [];
  let ok = true;
  for (const [index, source] of config.archiveSources.entries()) {
    if (!fs.existsSync(source.local)) {
      ok = false;
      summaries.push(`archive ${source.local}: source mount missing`);
      continue;
    }
    try {
      const result = await archiveSource(token, source, { logFile,
        includeSharedDumps: includeSharedDumpsForSource(index) });
      summaries.push(result.summary);
      if (!result.ok) ok = false;
    } catch (e) {
      ok = false;
      summaries.push(`archive ${source.remote}: ${String((e as Error).message).slice(0, 300)}`);
    }
  }
  // Prune only after every archive set uploaded+verified successfully.
  if (ok && config.pruneEnabled) {
    try {
      summaries.push(await runPrune(token, { dryRun: false }));
    } catch (e) {
      ok = false;
      summaries.push(String((e as Error).message).slice(0, 300));
    }
  }
  return { ok, summaries };
}

async function runArchive(token: string): Promise<boolean> {
  const startedAt = new Date().toISOString();
  const release = acquireRunLock("archive");
  const logFile = path.join(LOG_DIR, `archive-${dateStamp()}.log`);
  let result: { ok: boolean; summaries: string[] };
  try {
    if (!config.archiveSources.length) {
      throw new Error("ARCHIVE_SOURCES is not set; nothing to archive");
    }
    result = await runArchiveInner(token, logFile);
  } catch (e) {
    result = { ok: false, summaries: [String((e as Error).message).slice(0, 500)] };
  } finally {
    release();
  }
  const summary = result.summaries.join("; ") +
    `; ${await quotaSummary(token)}`;
  recordLastRun("archive", result.ok ? "success" : "failure", summary,
    startedAt);
  await notify("archive", result.ok ? "success" : "failure", summary);
  return result.ok;
}

async function runCheck(token: string,
    { sources = config.backupSources }: { sources?: Source[] } = {}):
    Promise<boolean> {
  const startedAt = new Date().toISOString();
  const release = acquireRunLock("check");
  const logFile = path.join(LOG_DIR, `check-${dateStamp()}.log`);
  let result: { ok: boolean; summaries: string[] };
  try {
    if (!sources.length) {
      throw new Error("BACKUP_SOURCES is not set; nothing to check");
    }
    result = await checkSources(sources, logFile);
  } catch (e) {
    result = { ok: false, summaries: [String((e as Error).message).slice(0, 500)] };
  } finally {
    release();
  }
  const summary = result.summaries.join("; ");
  recordLastRun("check", result.ok ? "success" : "failure", summary,
    startedAt);
  await notify("check", result.ok ? "success" : "failure", summary);
  return result.ok;
}

// --- unattended env-credential login -------------------------------------------
// Primary UX (like the NordVPN/Gluetun containers): set
// NORDLOCKER_USERNAME + NORDLOCKER_PASSWORD, start the container, it
// authenticates itself. Existing /config token state is always used first;
// env login runs ONLY when state is missing or the renew chain has died
// (bridge auth failure). Strictly rate-limited: at most one attempt per
// container start, with a persistent backoff (6h, doubling to 24h) after
// failures, so a wrong password can never lock the account via a loop.
const loginAttemptFile = path.join(CONFIG_DIR, ".login-attempt.json");
let envLoginAttemptedThisStart = false;

async function maybeEnvLogin(reason: string): Promise<boolean> {
  if (!config.credentials) return false;
  if (envLoginAttemptedThisStart) {
    log({ event: "env-login-skipped",
          note: "already attempted once this start" });
    return false;
  }
  let state: { failures: number; nextAllowed: number } =
    { failures: 0, nextAllowed: 0 };
  try {
    state = JSON.parse(fs.readFileSync(loginAttemptFile, "utf8")) as
      { failures: number; nextAllowed: number };
  }
  catch {}
  if (Date.now() < (state.nextAllowed || 0)) {
    log({ event: "env-login-backoff",
          nextAllowed: new Date(state.nextAllowed).toISOString(),
          note: "previous login attempt failed; not retrying yet " +
                "(account-lockout protection)" });
    return false;
  }
  envLoginAttemptedThisStart = true;
  log({ event: "env-login-start", reason,
        note: "authenticating with NORDLOCKER_USERNAME/PASSWORD" });
  try {
    const { runLogin } = await import("./login.js");
    await (runLogin as unknown as RunLoginFn)({
      credentials: config.credentials,
                     replaceExisting: true,
                     log: (msg: string) => log({ event: "env-login", msg }) });
    fs.rmSync(loginAttemptFile, { force: true });
    log({ event: "env-login-ok" });
    await notify("login", "success",
      "logged in with env credentials; backup state refreshed");
    return true;
  } catch (e) {
    const failures = (state.failures || 0) + 1;
    const backoffMs = Math.min(6 * 3600000 * 2 ** (failures - 1),
      24 * 3600000);
    try {
      fs.writeFileSync(loginAttemptFile, JSON.stringify({
        failures, lastAttempt: new Date().toISOString(),
        nextAllowed: Date.now() + backoffMs,
      }), { mode: 0o600 });
    } catch {}
    const msg = String((e as Error).message || e).slice(0, 300);
    log({ event: "env-login-failed", error: msg, failures,
          nextAllowed: new Date(Date.now() + backoffMs).toISOString() });
    await notify("login", "failure",
      `env-credential login failed: ${msg}. Next automatic attempt ` +
      `after ${new Date(Date.now() + backoffMs).toISOString()}; or run ` +
      `the interactive login command.`);
    return false;
  }
}

// Start the bridge; if it dies on auth (exit 3: renew chain dead / MFA
// re-login required) and env credentials are configured, re-login once
// (rate-limited) and start again.
async function startBridgeWithRecovery(token: string): Promise<void> {
  try {
    await startBridge(token);
    return;
  } catch (e) {
    if (lastBridgeExitCode !== 3 || !config.credentials) throw e;
    log({ event: "bridge-auth-failed",
          note: "token renew chain appears dead; attempting env re-login" });
    if (!await maybeEnvLogin("bridge auth failure")) throw e;
    await startBridge(token);
  }
}

// --- serve mode -------------------------------------------------------------------
async function serve(token: string): Promise<void> {
  log({ event: "config", ...configSummary(config) });
  for (const warning of config.warnings) {
    log({ event: "config-warning", warning });
  }
  if (!hasLoginState()) {
    if (config.credentials) {
      await maybeEnvLogin("no login state");
    }
    if (!hasLoginState()) {
      log({ event: "waiting-for-login",
            note: config.credentials
              ? "env login did not produce state (see above); waiting. " +
                "Fix credentials and restart, or run interactive login."
              : "no login state in /config and no " +
                "NORDLOCKER_USERNAME/PASSWORD set. Set them and restart, " +
                "or run: docker compose run --rm nordlocker-backup login" });
      while (!hasLoginState() && !shuttingDown) await sleep(15000);
      if (shuttingDown) return;
      log({ event: "login-state-found", note: "starting bridge" });
    }
  }
  await startBridgeWithRecovery(token);

  // Bridge watchdog: restart on repeated health failures (wedge). During a
  // copy, stall detection handles recovery; the watchdog covers idle wedges
  // and bridge crashes.
  let healthFailures = 0;
  const watchdog = setInterval(async () => {
    if (shuttingDown) return;
    if (!bridgeProc) {
      healthFailures++;
    } else if (await bridgeHealthy(token)) {
      healthFailures = 0;
      return;
    } else {
      healthFailures++;
    }
    log({ event: "bridge-unhealthy", failures: healthFailures });
    if (healthFailures >= 3) {
      healthFailures = 0;
      try {
        await stopBridge();
        await startBridgeWithRecovery(token);
      }
      catch (e) {
        log({ event: "bridge-restart-failed",
              error: String((e as Error).message).slice(0, 300) });
        await notify("bridge", "failure",
          `bridge restart failed: ${String((e as Error).message).slice(0, 200)}`);
      }
    }
  }, 30000);
  watchdog.unref?.();

  const jobs: ScheduledJob[] = [];
  if (config.backupSchedule && config.backupSources.length) {
    jobs.push({ kind: "backup", cron: config.backupSchedule,
      run: () => runBackup(token, {
        // Archives piggyback on the backup run only when no archive
        // schedule is configured (ARCHIVE_SCHEDULE=none).
        includeArchive: !config.archiveSchedule &&
          config.archiveSources.length > 0,
      }) });
  } else if (config.backupSchedule) {
    log({ event: "scheduler-warning",
          warning: "BACKUP_SCHEDULE is set but BACKUP_SOURCES is empty; " +
                   "scheduled backups will not run" });
  }
  if (config.archiveSchedule && config.archiveSources.length) {
    jobs.push({ kind: "archive", cron: config.archiveSchedule,
      run: () => runArchive(token) });
  }
  if (config.checkSchedule && config.backupSources.length) {
    jobs.push({ kind: "check", cron: config.checkSchedule,
      run: () => runCheck(token) });
  }
  for (const job of jobs) {
    log({ event: "scheduled", kind: job.kind, cron: job.cron.expr,
          tz: config.tz,
          next: nextCronRun(job.cron, new Date(), config.tz).toISOString() });
  }

  if (config.backupOnStart && config.backupSources.length) {
    log({ event: "backup-on-start" });
    runBackup(token, {
      includeArchive: !config.archiveSchedule &&
        config.archiveSources.length > 0,
    }).catch((e: unknown) => log({ event: "backup-error",
                          error: String((e as Error).message).slice(0, 300) }));
  }

  while (!shuttingDown) {
    if (!jobs.length) { await sleep(60000); continue; }
    const now = new Date();
    let soonest: ScheduledJob | null = null;
    for (const job of jobs) {
      const next = nextCronRun(job.cron, now, config.tz);
      job.next = next;
      if (!soonest || next < (soonest.next as Date)) soonest = job;
    }
    // jobs is non-empty here, so soonest and its next were just set.
    const soonestJob = soonest as ScheduledJob & { next: Date };
    const waitMs = Math.min(soonestJob.next.getTime() - now.getTime(), 60000);
    await sleep(Math.max(waitMs, 250));
    if (shuttingDown) break;
    if (Date.now() >= soonestJob.next.getTime() - 250) {
      log({ event: "scheduled-run", kind: soonestJob.kind });
      try { await soonestJob.run(); }
      catch (e) {
        log({ event: "scheduled-run-error", kind: soonestJob.kind,
              error: String((e as Error).message).slice(0, 300) });
      }
      // Avoid re-firing the same minute.
      await sleep(61000 - (Date.now() % 60000));
    }
  }
  clearInterval(watchdog);
  await stopBridge();
}

function selectBackupSources(args: string[]): Source[] {
  const selectors: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--source") {
      if (!args[i + 1]) throw new Error("--source requires a value");
      selectors.push(args[++i]);
    } else if (args[i].startsWith("--source=")) {
      selectors.push(args[i].slice("--source=".length));
    }
  }
  if (!selectors.length) return config.backupSources;
  const selected = config.backupSources.filter((source) =>
    selectors.some((selector) => selector === source.local ||
      selector === source.remote ||
      selector === path.basename(source.local) ||
      selector === path.basename(source.remote)));
  if (!selected.length) {
    throw new Error(`--source matched no BACKUP_SOURCES entry: ` +
      selectors.join(", "));
  }
  return selected;
}

// --- main ---------------------------------------------------------------------------
async function main(): Promise<number> {
  const [mode = "serve", ...args] = process.argv.slice(2);
  const dryRun = args.includes("--dry-run") || config.backupDryRun;

  if (mode === "validate") {
    console.log(JSON.stringify(
      { config: configSummary(config), warnings: config.warnings }, null, 2));
    return 0;
  }
  if (mode === "help" || mode === "--help" || mode === "-h") {
    console.log("usage: nordlocker-backup " +
      "<serve|backup [--dry-run] [--source REMOTE]|" +
      "check [--source REMOTE]|archive|login|quota|status|" +
      "prune [--dry-run]|validate|fetch-assets>");
    return 0;
  }

  ensureDirs();
  if (config.fetchAssets) {
    const result = await ensureAssetsTyped({
      webDir: WEB_DIR, baseUrl: config.assetBaseUrl,
      log: (msg: string) => log({ event: "asset-fetch", msg }),
    });
    if (result.downloaded.length) {
      log({ event: "assets-fetched", files: result.downloaded });
    }
  } else {
    log({ event: "asset-fetch-disabled",
          note: "NL_FETCH_ASSETS=0; pinned assets must already exist in /config/web" });
  }
  if (mode === "fetch-assets") {
    log({ event: "assets-ok", webDir: WEB_DIR });
    return 0;
  }

  if (mode === "login") {
    if (bridgeSessionActive() && process.env.NL_LOGIN_FORCE !== "1") {
      console.error(
        "The main container's bridge session is active. Stop it first " +
        "(docker compose stop), then run login as a one-off container. " +
        "Two sessions sharing /config race on token renewal. " +
        "NL_LOGIN_FORCE=1 overrides (not recommended).");
      return 3;
    }
    const { runLogin } = await import("./login.js");
    await (runLogin as unknown as RunLoginFn)();
    return 0;
  }

  const token = bridgeToken();
  writeRcloneConfig(token);

  process.on("SIGTERM", () => { shuttingDown = true; });
  process.on("SIGINT", () => { shuttingDown = true; });

  if (mode === "serve") {
    await serve(token);
    return 0;
  }

  if (mode === "status") {
    const healthy = await bridgeHealthy(token);
    const last: Record<string, unknown> = {};
    for (const kind of ["backup", "archive", "check"]) {
      try {
        last[kind] = JSON.parse(fs.readFileSync(
          path.join(CONFIG_DIR, `last-${kind}.json`), "utf8"));
      } catch { last[kind] = null; }
    }
    console.log(JSON.stringify({
      config: configSummary(config), warnings: config.warnings,
      loginState: hasLoginState(), bridgeHealthy: healthy,
      recheckQueue: recheckQueueCount(), lastRuns: last,
    }, null, 2));
    return healthy ? 0 : 1;
  }
  if (mode === "quota") {
    if (!await bridgeHealthy(token)) {
      console.error("bridge is not running; run quota via docker exec " +
        "into the serve container, or start the container first");
      return 1;
    }
    console.log(await quotaSummary(token));
    return 0;
  }

  if (!hasLoginState() && config.credentials) {
    await maybeEnvLogin("no login state (one-shot mode)");
  }
  if (!hasLoginState()) {
    console.error("no login state in /config; set " +
      "NORDLOCKER_USERNAME/PASSWORD or run the login command first");
    return 3;
  }
  const startedBridge = await ensureBridge(token);
  try {
    switch (mode) {
      case "backup":
        return await runBackup(token, {
          dryRun,
          sources: selectBackupSources(args),
          includeArchive: !config.archiveSchedule &&
            config.archiveSources.length > 0,
        }) ? 0 : 1;
      case "check":
        return await runCheck(token,
          { sources: selectBackupSources(args) }) ? 0 : 1;
      case "archive": return await runArchive(token) ? 0 : 1;
      case "prune": {
        // Dry-run unless --apply is explicit: deleting is never the default
        // for a manual command.
        const apply = args.includes("--apply");
        console.log(await runPrune(token, { dryRun: !apply }));
        return 0;
      }
      default:
        console.error(`unknown mode: ${mode} (try: help)`);
        return 2;
    }
  } finally {
    if (startedBridge) await stopBridge();
  }
}

main().then((code) => process.exit(code ?? 0)).catch((e: unknown) => {
  console.error(`error: ${String((e as Error | null)?.message || e).slice(0, 1000)}`);
  process.exit(e instanceof ConfigError ? 2 : 1);
});
