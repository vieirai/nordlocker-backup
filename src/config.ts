// Environment-variable configuration for the nordlocker-backup container.
// Pure parsing/validation (no I/O) so it is unit-testable offline.
// See README.md / .env.example for the documented variable list.
import * as fs from "node:fs";
import { parseCron, type CronSchedule } from "./cron.js";

export type { CronSchedule };

export type ConfigEnv = Readonly<Record<string, string | undefined>>;

export interface SourceConfig {
  local: string;
  remote: string;
  excludes: string[];
}

export type BackupSource = SourceConfig;
export type ArchiveSource = SourceConfig;

export interface ParseSourcesOptions {
  label?: string;
  allowNonBackup?: boolean;
}

export interface PostgresDumpConfig {
  name: string;
  host: string;
  port: number;
  database: string;
  user: string;
  passwordFile: string | null;
}

export type PostgresDump = PostgresDumpConfig;

export interface CredentialsConfig {
  username: string;
  password: string;
  cloudPassword: string;
  totpSecret: string | null;
}

export type Credentials = CredentialsConfig;

export type NotifyEvent = "failure" | "success";

export interface ScheduleConfig {
  backupSchedule: CronSchedule | null;
  archiveSchedule: CronSchedule | null;
  checkSchedule: CronSchedule | null;
  backupOnStart: boolean;
  backupCheck: boolean;
  backupDryRun: boolean;
}

export interface ArchiveConfig {
  archiveSources: SourceConfig[];
  pruneEnabled: boolean;
  retentionKeep: number;
  archiveChunkSize: number;
  archiveExcludes: string[];
  archiveDefaultExcludes: boolean;
  archiveExcludeArtwork: boolean;
  archiveSqliteBackup: boolean;
  archiveSqliteStrict: boolean;
  preArchiveHook: string | null;
  archiveStagingDir: string;
}

export interface PostgresConfig {
  postgresDumps: PostgresDumpConfig[];
  postgresDumpGlobals: boolean;
  postgresPassword: string | null;
}

export interface RcloneConfig {
  rcloneTransfers: number;
  rcloneCheckers: number;
  rcloneRetries: number;
  rcloneExtraArgs: string[];
}

export interface BridgeConfig {
  bridgeToken: string | null;
  bridgeMaxConcurrent: number;
  nlThreads: number;
}

export interface NotificationConfig {
  notifyWebhookUrl: string | null;
  notifyWebhookAuth: string | null;
  notifyOn: NotifyEvent[];
  notifyOnFailure: boolean;
  notifyOnSuccess: boolean;
}

export interface AssetConfig {
  fetchAssets: boolean;
  assetBaseUrl: string;
}

export interface Config extends ScheduleConfig, ArchiveConfig,
  PostgresConfig, RcloneConfig, BridgeConfig, NotificationConfig,
  AssetConfig {
  warnings: string[];
  tz: string;
  backupSources: SourceConfig[];
  remoteRoot: string;
  versioning: boolean;
  credentials: CredentialsConfig | null;
  stallTimeoutSec: number;
  stallRetries: number;
  allowNonBackup: boolean;
}

export type NordLockerConfig = Config;

export interface PostgresDumpSummary {
  name: string;
  host: string;
  port: number;
  database: string;
  user: string;
  passwordFile: "(set)" | null;
}

export interface CredentialsSummary {
  username: "(set)";
  password: "(set)";
  cloudPassword: string;
  totpSecret: "(set)" | null;
}

export interface NotifySummary {
  webhook: "(set)";
  on: NotifyEvent[];
}

export interface ConfigSummary {
  tz: string;
  backupSources: SourceConfig[];
  archiveSources: SourceConfig[];
  backupSchedule: string | null;
  archiveSchedule: string | null;
  checkSchedule: string | null;
  backupOnStart: boolean;
  backupCheck: boolean;
  remoteRoot: string;
  versioning: boolean;
  pruneEnabled: boolean;
  retentionKeep: number;
  pruneRoots: string[];
  rcloneTransfers: number;
  rcloneCheckers: number;
  archiveExcludes: string[];
  archiveDefaultExcludes: boolean;
  archiveExcludeArtwork: boolean;
  archiveSqliteBackup: boolean;
  archiveSqliteStrict: boolean;
  postgresDumpGlobals: boolean;
  postgresDumps: PostgresDumpSummary[];
  preArchiveHook: string | null;
  credentials: CredentialsSummary | null;
  notify: NotifySummary | null;
}

export class ConfigError extends Error {
  constructor(message: string) { super(message); this.name = "ConfigError"; }
}

export function parseBool(value: string | undefined, fallback = false): boolean {
  if (value === undefined || value === "") return fallback;
  if (/^(1|true|yes|on)$/i.test(String(value).trim())) return true;
  if (/^(0|false|no|off)$/i.test(String(value).trim())) return false;
  throw new ConfigError(`expected a boolean (1/0, true/false), got: ${value}`);
}

export function parseIntRange(
  value: string | undefined,
  fallback: number,
  min: number,
  max: number,
  label: string,
): number {
  if (value === undefined || value === "") return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new ConfigError(`${label} must be an integer ${min}..${max}, got: ${value}`);
  }
  return n;
}

// "1GiB", "512MiB", "2G", "1048576" -> bytes.
export function parseSize(value: string | undefined, fallback: number): number {
  if (value === undefined || value === "") return fallback;
  const m = String(value).trim().match(/^(\d+(?:\.\d+)?)\s*([KMGT]i?B?)?$/i);
  if (!m) throw new ConfigError(`invalid size: ${value}`);
  const mult: Record<string, number> = {
    "": 1, K: 1e3, M: 1e6, G: 1e9, T: 1e12,
    KI: 1024, MI: 1024 ** 2, GI: 1024 ** 3, TI: 1024 ** 4,
    KB: 1e3, MB: 1e6, GB: 1e9, TB: 1e12,
    KIB: 1024, MIB: 1024 ** 2, GIB: 1024 ** 3, TIB: 1024 ** 4 };
  const unit = (m[2] || "").toUpperCase();
  if (!(unit in mult)) throw new ConfigError(`invalid size unit: ${value}`);
  return Math.floor(Number(m[1]) * mult[unit]);
}

// Validate a vault-relative remote path ("unraid/photos"). Returns the
// normalised path without leading/trailing slashes.
export function parseRemotePath(
  value: string | null | undefined,
  label = "remote path",
): string {
  let p = String(value || "").trim();
  p = p.replace(/^nordlocker:/, "").replace(/^\/+/, "").replace(/\/+$/, "");
  if (!p) throw new ConfigError(`${label} must not be empty`);
  const segments = p.split("/");
  for (const s of segments) {
    if (!s || s === "." || s === ".." || /[\\\0-\x1f\x7f]/.test(s)) {
      throw new ConfigError(`${label} has an invalid segment: ${value}`);
    }
  }
  if (segments[0] === ".versions") {
    throw new ConfigError(`${label} must not be inside /.versions: ${value}`);
  }
  return segments.join("/");
}

// BACKUP_SOURCES / ARCHIVE_SOURCES: semicolon-separated local:remote pairs,
// e.g. "/backup/photos:unraid/photos;/backup/documents:unraid/documents".
// A source may carry its own comma-separated exclude patterns after a pipe:
// "/backup/immich-upload:unraid/immich-upload|encoded-video/**,thumbs/**".
// Per-source excludes matter when only one source has regenerable trees;
// a global RCLONE_EXTRA_ARGS exclude would silently change every source.
export function parseSources(
  value: string | null | undefined,
  { label = "BACKUP_SOURCES", allowNonBackup = false }: ParseSourcesOptions = {},
): SourceConfig[] {
  if (!value || !String(value).trim()) return [];
  const out: SourceConfig[] = [];
  const seenRemote = new Set<string>();
  for (const pair of String(value).split(";").map((s) => s.trim()).filter(Boolean)) {
    const pipeParts = pair.split("|");
    if (pipeParts.length > 2) {
      throw new ConfigError(
        `${label} entry has more than one exclude separator: ${pair}`);
    }
    const [sourcePair, excludeText] = pipeParts;
    const excludes = excludeText === undefined ? [] :
      excludeText.split(",").map((s) => s.trim()).filter(Boolean);
    if (excludeText !== undefined && !excludes.length) {
      throw new ConfigError(`${label} entry has empty excludes: ${pair}`);
    }
    for (const pattern of excludes) {
      if (pattern.startsWith("-") || /[\0-\x1f\x7f;|]/.test(pattern)) {
        throw new ConfigError(
          `${label} exclude pattern is invalid: ${pattern}`);
      }
    }
    const idx = sourcePair.indexOf(":");
    if (idx < 1) {
      throw new ConfigError(
        `${label} entry must be local:remote, got: ${pair}`);
    }
    const local = sourcePair.slice(0, idx).trim().replace(/\/+$/, "") || "/";
    const remote = parseRemotePath(sourcePair.slice(idx + 1),
      `${label} remote`);
    if (!local.startsWith("/")) {
      throw new ConfigError(`${label} local path must be absolute: ${pair}`);
    }
    if (!allowNonBackup && local !== "/backup" && !local.startsWith("/backup/")) {
      throw new ConfigError(
        `${label} local path must be under /backup (mount sources read-only ` +
        `there), got: ${local}. Set ALLOW_NON_BACKUP_SOURCES=1 to override.`);
    }
    if (seenRemote.has(remote)) {
      throw new ConfigError(`${label} has a duplicate remote: ${remote}`);
    }
    seenRemote.add(remote);
    out.push({ local, remote, excludes });
  }
  return out;
}

// Split RCLONE_EXTRA_ARGS shell-style (single/double quotes honoured).
export function splitArgs(value: string | null | undefined): string[] {
  const args: string[] = [];
  let cur = "";
  let quote: string | null = null;
  for (const ch of String(value || "")) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === "'" || ch === '"') quote = ch;
    else if (/\s/.test(ch)) {
      if (cur) { args.push(cur); cur = ""; }
    } else cur += ch;
  }
  if (quote) throw new ConfigError("RCLONE_EXTRA_ARGS has an unterminated quote");
  if (cur) args.push(cur);
  return args;
}

// Flags that could delete, move, or reconfigure the remote are refused in
// RCLONE_EXTRA_ARGS. This tool is copy-not-sync by design; the bridge also
// refuses DELETE, but defence in depth starts at argument parsing.
const BLOCKED_ARG_RE =
  /^--(delete|sync|purge|move|copyto|moveto|config|rc|password|ask-password|backup-dir|track-renames|check-first|immutable|max-delete|min-age.*delete)/;
export function parseExtraArgs(value: string | null | undefined): string[] {
  const args = splitArgs(value);
  for (const arg of args) {
    if (BLOCKED_ARG_RE.test(arg)) {
      throw new ConfigError(
        `RCLONE_EXTRA_ARGS must not contain ${arg}: deletes/sync/remote ` +
        `reconfiguration are disabled by design in nordlocker-backup`);
    }
    if (!arg.startsWith("-") && !/^[A-Za-z0-9_.*/?[\]{}!-]+$/.test(arg)) {
      // Bare values are expected only as flag values (e.g. --exclude PATTERN);
      // anything shell-metacharacter-ish is refused.
      throw new ConfigError(`RCLONE_EXTRA_ARGS value looks unsafe: ${arg}`);
    }
  }
  return args;
}

// POSTGRES_DUMPS: semicolon-separated entries, no docker.sock needed:
//   name=host:port:database:user@/config/secrets/name-pg-password
// The @file part is optional (passwordless/trust auth, or PGPASSWORD_FILE
// style setups); the file must contain only the password. Dumps are taken
// over the network with pg_dump -Fc and included in the archive set.
// Put the database containers on a shared Docker network with this
// container so hostnames resolve.
export function parsePostgresDumps(
  value: string | null | undefined,
): PostgresDumpConfig[] {
  if (!value || !String(value).trim()) return [];
  const out: PostgresDumpConfig[] = [];
  for (const entry of String(value).split(";").map((s) => s.trim()).filter(Boolean)) {
    const eq = entry.indexOf("=");
    if (eq < 1) {
      throw new ConfigError(
        `POSTGRES_DUMPS entry must be name=host:port:db:user[@passwordFile], got: ${entry}`);
    }
    const name = entry.slice(0, eq).trim();
    let rest = entry.slice(eq + 1).trim();
    let passwordFile: string | null = null;
    const at = rest.lastIndexOf("@");
    if (at > 0) {
      passwordFile = rest.slice(at + 1).trim();
      rest = rest.slice(0, at);
      if (!passwordFile.startsWith("/")) {
        throw new ConfigError(
          `POSTGRES_DUMPS password file must be an absolute path: ${entry}`);
      }
    }
    const parts = rest.split(":");
    if (parts.length !== 4 || parts.some((x) => !x.trim())) {
      throw new ConfigError(
        `POSTGRES_DUMPS entry must be name=host:port:db:user[@passwordFile], got: ${entry}`);
    }
    const [host, portText, database, user] = parts.map((x) => x.trim());
    const port = Number(portText);
    if (!/^[A-Za-z0-9._-]+$/.test(name) || !Number.isInteger(port) ||
        port < 1 || port > 65535) {
      throw new ConfigError(`POSTGRES_DUMPS entry invalid: ${entry}`);
    }
    out.push({ name, host, port, database, user, passwordFile });
  }
  return out;
}

// Default archive exclusions: regenerable/ephemeral only. Member names in
// the tar are <source-basename>/..., and GNU tar exclude wildcards match
// across directories, so these apply at any depth.
export const DEFAULT_ARCHIVE_EXCLUDES: readonly string[] = [
  "*.sock", "*.pid", "*.log", "*.tmp",
  "*/.cache/*", "*/cache/*", "*/Cache/*", "*/logs/*", "*/Logs/*",
  // This container's own staging/OPFS cache if its /config lives inside
  // an archived appdata tree (state/secrets themselves are kept).
  "*/nordlocker-backup/staging/*", "*/nordlocker-backup/opfs/*",
];
// Opt-in (ARCHIVE_EXCLUDE_ARTWORK=1): re-downloadable artwork/metadata
// trees that dominate appdata archive size for media servers.
export const ARTWORK_ARCHIVE_EXCLUDES: readonly string[] = [
  "*/MediaCover/*", "*/Metadata/*", "*/Media/*",
  "*/artwork/*", "*/thumbs/*", "*/encoded-video/*",
];

// Secret from env or secret file (file wins). Gluetun-style naming:
// NAME_SECRETFILE is primary, NAME_FILE accepted as an alias. File
// contents: value with one trailing newline stripped. Never logged;
// summaries show only "(set)".
export function resolveSecret(env: ConfigEnv, name: string): string | null {
  const file = env[`${name}_SECRETFILE`] || env[`${name}_FILE`];
  if (file) {
    let value: string;
    try { value = fs.readFileSync(file, "utf8"); }
    catch (e) {
      const detail = e instanceof Error && "code" in e &&
          typeof e.code === "string" && e.code
        ? e.code
        : e instanceof Error ? e.message : String(e);
      throw new ConfigError(
        `${name}_SECRETFILE cannot be read (${file}): ${detail}`);
    }
    return value.replace(/\r?\n$/, "");
  }
  return env[name] || null;
}

export function loadConfig(env: ConfigEnv = process.env): Config {
  const allowNonBackup = parseBool(env.ALLOW_NON_BACKUP_SOURCES, false);
  const backupSources = parseSources(env.BACKUP_SOURCES,
    { label: "BACKUP_SOURCES", allowNonBackup });
  const archiveSources = parseSources(env.ARCHIVE_SOURCES,
    { label: "ARCHIVE_SOURCES", allowNonBackup });

  const schedule = (
    value: string | undefined,
    fallback: string,
    label: string,
  ): CronSchedule | null => {
    const expr = (value === undefined || value === "") ? fallback : value.trim();
    if (!expr) return null;
    try { return parseCron(expr); }
    catch (e) {
      throw new ConfigError(
        `${label}: ${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const tz = env.TZ || "UTC";
  try { new Intl.DateTimeFormat("en-GB", { timeZone: tz }); }
  catch { throw new ConfigError(`TZ is not a valid timezone: ${tz}`); }

  // Notifications: NOTIFY_ON_FAILURE / NOTIFY_ON_SUCCESS booleans
  // (NOTIFY_ON=failure,success accepted as a legacy alias).
  let notifyOnFailure = parseBool(env.NOTIFY_ON_FAILURE, true);
  let notifyOnSuccess = parseBool(env.NOTIFY_ON_SUCCESS, false);
  if (env.NOTIFY_ON) {
    const parts = env.NOTIFY_ON.split(",").map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    for (const n of parts) {
      if (!["success", "failure"].includes(n)) {
        throw new ConfigError(`NOTIFY_ON entries must be success/failure, got: ${n}`);
      }
    }
    notifyOnFailure = parts.includes("failure");
    notifyOnSuccess = parts.includes("success");
  }
  const notifyOn: NotifyEvent[] = [
    ...(notifyOnFailure ? ["failure" as const] : []),
    ...(notifyOnSuccess ? ["success" as const] : []),
  ];

  const remoteRoot = env.REMOTE_ROOT
    ? parseRemotePath(env.REMOTE_ROOT, "REMOTE_ROOT") : "";

  const warnings: string[] = [];
  if (env.NORDLOCKER_RECOVERY_KEY || env.NORDLOCKER_RECOVERY_KEY_FILE) {
    warnings.push("NORDLOCKER_RECOVERY_KEY is set but is NEVER accepted " +
      "or stored by this tool; remove it from the environment");
  }
  // Credentials: username/password are the primary pair. Cloud password
  // defaults to the account password when unset (many accounts use the
  // same); TOTP secret is optional and only needed for unattended
  // re-login when MFA is required. Existing /config token state is always
  // used first; env credentials only log in when state is missing or the
  // renew chain has died, rate-limited (see supervisor).
  const username = resolveSecret(env, "NORDLOCKER_USERNAME") ||
    resolveSecret(env, "NORDLOCKER_EMAIL");
  const password = resolveSecret(env, "NORDLOCKER_PASSWORD");
  const cloudPassword = resolveSecret(env, "NORDLOCKER_CLOUD_PASSWORD") ||
    password;
  const totpSecret = resolveSecret(env, "NORDLOCKER_TOTP_SECRET");
  if ((username && !password) || (!username && password)) {
    warnings.push("NORDLOCKER_USERNAME and NORDLOCKER_PASSWORD must be " +
      "set together for env login; ignoring incomplete credentials");
  }
  const credentials: CredentialsConfig | null = (username && password)
    ? { username, password, cloudPassword: cloudPassword ?? password,
        totpSecret }
    : null;
  const pruneEnabled = parseBool(env.PRUNE_ENABLED, false);
  // Retention defaults to keep-latest-1, but that alone deletes nothing:
  // prune additionally requires PRUNE_ENABLED=1 and ARCHIVE_SOURCES.
  const retentionKeep = parseIntRange(
    env.ARCHIVE_RETENTION_KEEP ?? env.RETENTION_KEEP, 1, 0, 52,
    "ARCHIVE_RETENTION_KEEP");
  if (pruneEnabled && !archiveSources.length) {
    throw new ConfigError(
      "PRUNE_ENABLED=1 requires ARCHIVE_SOURCES (prune only ever applies " +
      "to dated archive sets)");
  }
  if (pruneEnabled && retentionKeep < 1) {
    throw new ConfigError(
      "PRUNE_ENABLED=1 requires ARCHIVE_RETENTION_KEEP >= 1 (the latest " +
      "dated set is never pruned)");
  }
  if (!pruneEnabled && archiveSources.length) {
    warnings.push("PRUNE_ENABLED=0: dated archive sets will accumulate " +
      "and count against quota (ARCHIVE_RETENTION_KEEP alone never " +
      "deletes anything)");
  }
  // Archive schedule defaults to weekly Sunday 04:30; it is inert unless
  // ARCHIVE_SOURCES is set. Set ARCHIVE_SCHEDULE="" is not possible via
  // most UIs, so "none"/"off" disables a schedule explicitly.
  const archiveSchedule = /^(none|off)$/i.test(env.ARCHIVE_SCHEDULE || "")
    ? null
    : schedule(env.ARCHIVE_SCHEDULE, "30 4 * * 0", "ARCHIVE_SCHEDULE");
  const checkSchedule = /^(none|off)$/i.test(env.CHECK_SCHEDULE || "")
    ? null
    : schedule(env.CHECK_SCHEDULE, "", "CHECK_SCHEDULE");
  if (!backupSources.length) {
    warnings.push("BACKUP_SOURCES is not set: bridge will serve and the " +
      "scheduler will idle; no backups will run until it is configured");
  }

  return {
    warnings,
    tz,
    backupSources,
    archiveSources,
    backupSchedule: /^(none|off)$/i.test(env.BACKUP_SCHEDULE || "")
      ? null
      : schedule(env.BACKUP_SCHEDULE, "30 2 * * *", "BACKUP_SCHEDULE"),
    archiveSchedule,
    checkSchedule,
    backupOnStart: parseBool(env.BACKUP_ON_START, false),
    backupCheck: parseBool(env.VERIFY_AFTER_BACKUP ?? env.BACKUP_CHECK, false),
    backupDryRun: parseBool(env.BACKUP_DRY_RUN, false),
    remoteRoot,
    // Versioning defaults ON: without it, a changed file at an existing
    // destination fails the copy with 409 by design (no overwrite), so
    // daily backups of changing files would error. Old versions move to
    // /.versions/<date>/... and are never auto-pruned.
    versioning: parseBool(env.VERSIONING_ENABLED ?? env.VERSIONING, true),
    pruneEnabled,
    retentionKeep,
    archiveChunkSize: parseSize(env.ARCHIVE_CHUNK_SIZE, 1024 ** 3),
    archiveExcludes: (env.ARCHIVE_EXCLUDES || "").split(/[,;]/)
      .map((s) => s.trim()).filter(Boolean),
    archiveDefaultExcludes: parseBool(env.ARCHIVE_DEFAULT_EXCLUDES, true),
    archiveExcludeArtwork: parseBool(env.ARCHIVE_EXCLUDE_ARTWORK, false),
    archiveSqliteBackup: parseBool(env.ARCHIVE_SQLITE_BACKUP, true),
    archiveSqliteStrict: parseBool(env.ARCHIVE_SQLITE_STRICT, true),
    postgresDumps: parsePostgresDumps(env.POSTGRES_DUMPS),
    postgresDumpGlobals: parseBool(env.POSTGRES_DUMP_GLOBALS, false),
    preArchiveHook: env.PRE_ARCHIVE_HOOK || null,
    archiveStagingDir: env.ARCHIVE_STAGING_DIR || "/config/staging",
    rcloneTransfers: parseIntRange(env.RCLONE_TRANSFERS, 6, 1, 64, "RCLONE_TRANSFERS"),
    rcloneCheckers: parseIntRange(env.RCLONE_CHECKERS, 16, 1, 128, "RCLONE_CHECKERS"),
    rcloneRetries: parseIntRange(env.RCLONE_RETRIES, 5, 0, 20, "RCLONE_RETRIES"),
    rcloneExtraArgs: parseExtraArgs(env.RCLONE_EXTRA_ARGS),
    credentials,
    bridgeToken: resolveSecret(env, "BRIDGE_TOKEN"),
    postgresPassword: resolveSecret(env, "POSTGRES_PASSWORD"),
    bridgeMaxConcurrent: parseIntRange(
      env.BRIDGE_MAX_CONCURRENT, 16, 1, 64, "BRIDGE_MAX_CONCURRENT"),
    nlThreads: parseIntRange(env.NL_THREADS, 4, 1, 32, "NL_THREADS"),
    notifyWebhookUrl: env.NOTIFY_WEBHOOK_URL || null,
    notifyWebhookAuth: resolveSecret(env, "NOTIFY_WEBHOOK_AUTH"),
    notifyOn, notifyOnFailure, notifyOnSuccess,
    stallTimeoutSec: parseIntRange(
      env.BACKUP_STALL_TIMEOUT, 300, 0, 86400, "BACKUP_STALL_TIMEOUT"),
    stallRetries: parseIntRange(
      env.BACKUP_STALL_RETRIES, 3, 0, 10, "BACKUP_STALL_RETRIES"),
    fetchAssets: parseBool(env.NL_FETCH_ASSETS, true),
    assetBaseUrl: (env.NL_ASSET_BASE_URL ||
      "https://cloud.nordlocker.com/assets").replace(/\/+$/, ""),
    allowNonBackup,
  };
}

// Absolute vault prune roots for the archive bases (jail prefix included).
// Empty when retention is off, which disables the bridge prune endpoint.
export function pruneRootsFor(
  config: Pick<Config, "pruneEnabled" | "retentionKeep" |
    "archiveSources" | "remoteRoot">,
): string[] {
  if (!config.pruneEnabled || !config.retentionKeep ||
      !config.archiveSources.length) return [];
  return config.archiveSources.map((s) =>
    "/" + [config.remoteRoot, s.remote].filter(Boolean).join("/"));
}

export function configSummary(config: Config): ConfigSummary {
  return {
    tz: config.tz,
    backupSources: config.backupSources,
    archiveSources: config.archiveSources,
    backupSchedule: config.backupSchedule?.expr ?? null,
    archiveSchedule: config.archiveSchedule?.expr ?? null,
    checkSchedule: config.checkSchedule?.expr ?? null,
    backupOnStart: config.backupOnStart,
    backupCheck: config.backupCheck,
    remoteRoot: config.remoteRoot || "(whole vault)",
    versioning: config.versioning,
    pruneEnabled: config.pruneEnabled,
    retentionKeep: config.retentionKeep,
    pruneRoots: pruneRootsFor(config),
    rcloneTransfers: config.rcloneTransfers,
    rcloneCheckers: config.rcloneCheckers,
    archiveExcludes: config.archiveExcludes,
    archiveDefaultExcludes: config.archiveDefaultExcludes,
    archiveExcludeArtwork: config.archiveExcludeArtwork,
    archiveSqliteBackup: config.archiveSqliteBackup,
    archiveSqliteStrict: config.archiveSqliteStrict,
    postgresDumpGlobals: config.postgresDumpGlobals,
    postgresDumps: config.postgresDumps.map((d) => ({
      name: d.name, host: d.host, port: d.port, database: d.database,
      user: d.user, passwordFile: d.passwordFile ? "(set)" : null })),
    preArchiveHook: config.preArchiveHook,
    credentials: config.credentials ? {
      username: "(set)", password: "(set)",
      cloudPassword: config.credentials.cloudPassword ===
        config.credentials.password ? "(defaults to password)" : "(set)",
      totpSecret: config.credentials.totpSecret ? "(set)" : null,
    } : null,
    notify: config.notifyWebhookUrl
      ? { webhook: "(set)", on: config.notifyOn } : null,
  };
}
