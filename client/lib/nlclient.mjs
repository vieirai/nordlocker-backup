// NordLocker headless client library over pinned NLCore WASM (web 5.11.9 /
// NLCore 6.2.1). Copy-not-sync semantics. The ONLY delete operation is
// softDeleteNode(), hard-scoped to dated appdata/flash sets (see
// lib/prune.mjs, configured roots only); there is no hard-delete path.
// Secrets are read from mode-600 files (or env paths) and never logged.
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createHash, createCipheriv, createDecipheriv, diffieHellman,
  generateKeyPairSync, createPrivateKey, createPublicKey, hkdfSync,
  randomBytes, timingSafeEqual } from "node:crypto";
import { installBrowserEnv, WEB_DIR, NL_HOME_DIR, netLog } from "./browser_env.mjs";
import { installWorkerShim } from "./worker_shim.mjs";
import { assertPruneScope, planTreeDelete } from "./prune.mjs";

export { netLog };
export const PINNED_WEB_VERSION = "5.11.9";
const VENDOR_ASSET = "vendor.5.11.9-DuZl4MLa2kkrzd_6Mjsd.js";

export class NLError extends Error {
  constructor(message, exitCode = 1, code = null) {
    super(message); this.exitCode = exitCode; this.code = code;
  }
}
// Exit codes: 2 usage, 3 auth/MFA, 4 not found, 5 conflict, 6 canary/version,
// 7 core/network error, 8 quota.

const CONFIG_DIR = process.env.NL_CONFIG_DIR ||
  path.join(os.homedir(), ".config", "nordlocker-backup");
const TOKEN_FILE = process.env.NL_TOKEN_FILE || path.join(CONFIG_DIR, "nordlocker-token.json");
const IDENTITY_FILE = process.env.NL_IDENTITY_FILE || path.join(CONFIG_DIR, "identity.json");
const DEVICE_KEY_FILE = process.env.NL_DEVICE_KEY_FILE || path.join(CONFIG_DIR, "device-key.json");

export const CONFIG_PATHS = { configDir: CONFIG_DIR, tokenFile: TOKEN_FILE,
  identityFile: IDENTITY_FILE, deviceKeyFile: DEVICE_KEY_FILE };
const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
export function writeJson600(p, obj) {
  fs.mkdirSync(path.dirname(p), { recursive: true, mode: 0o700 });
  const fd = fs.openSync(p, "w", 0o600);
  try { fs.writeSync(fd, JSON.stringify(obj)); } finally { fs.closeSync(fd); }
  fs.chmodSync(p, 0o600);
}
export function uuidToObj(uuid) {
  const hex = uuid.replace(/-/g, "");
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  const dv = new DataView(bytes.buffer);
  return { low: dv.getBigInt64(0, true), high: dv.getBigInt64(8, true) };
}
export function uuidObjToString(obj) {
  if (!obj) return null;
  const bytes = new Uint8Array(16);
  const dv = new DataView(bytes.buffer);
  dv.setBigInt64(0, BigInt(obj.low), true);
  dv.setBigInt64(8, BigInt(obj.high), true);
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- Device-key sealing -------------------------------------------------
// Seal the 96-byte device key to the identity public key: Ed25519 ->
// X25519 conversion (libsodium crypto_sign_ed25519_*_to_curve25519
// semantics), ephemeral X25519 ECDH, HKDF-SHA256, AES-256-GCM.
// NOTE: this only adds protection once the identity private key is NOT
// stored alongside (it is only needed for device re-registration, and can
// be re-derived from the Cloud password). See notes/client-build.md.
const P25519 = (1n << 255n) - 19n;
const modInv = (a, p) => {
  let [old_r, r] = [((a % p) + p) % p, p]; let [old_s, s] = [1n, 0n];
  while (r) { const q = old_r / r;
    [old_r, r] = [r, old_r - q * r]; [old_s, s] = [s, old_s - q * s]; }
  return ((old_s % p) + p) % p;
};
const leToBig = (buf) => { let v = 0n;
  for (let i = buf.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(buf[i]);
  return v; };
const bigToLe = (v, len) => { const b = Buffer.alloc(len);
  for (let i = 0; i < len; i++) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; };
export function ed25519PubToX25519(pub32) {
  const y = leToBig(pub32) & ((1n << 255n) - 1n);
  const u = ((1n + y) % P25519) * modInv(1n - y, P25519) % P25519;
  return bigToLe(u, 32);
}
export function ed25519SecretToX25519(secret64) {
  const seed = secret64.subarray(0, 32);
  const h = createHash("sha512").update(seed).digest();
  const k = Buffer.from(h.subarray(0, 32));
  k[0] &= 248; k[31] &= 127; k[31] |= 64;
  return k;
}
const x25519PubKeyObj = (raw32) => createPublicKey({ format: "jwk",
  key: { kty: "OKP", crv: "X25519", x: Buffer.from(raw32).toString("base64url") } });
const x25519PrivKeyObj = (raw32, pubRaw32) => createPrivateKey({ format: "jwk",
  key: { kty: "OKP", crv: "X25519", d: Buffer.from(raw32).toString("base64url"),
         x: Buffer.from(pubRaw32).toString("base64url") } });
function sealKeyFromShared(shared, salt) {
  return Buffer.from(hkdfSync("sha256", shared, salt,
    Buffer.from("nl-device-key-seal-v1"), 32));
}
export function sealDeviceKey(deviceKey, identityPub32) {
  const recipPub = ed25519PubToX25519(identityPub32);
  const eph = generateKeyPairSync("x25519");
  const ephPubRaw = Buffer.from(
    eph.publicKey.export({ format: "jwk" }).x, "base64url");
  const shared = diffieHellman({ privateKey: eph.privateKey,
    publicKey: x25519PubKeyObj(recipPub) });
  const salt = randomBytes(16), nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", sealKeyFromShared(shared, salt), nonce);
  const ct = Buffer.concat([cipher.update(deviceKey), cipher.final()]);
  return { v: 1, alg: "x25519-hkdf-sha256-aes-256-gcm",
    epk_b64: ephPubRaw.toString("base64"), salt_b64: salt.toString("base64"),
    nonce_b64: nonce.toString("base64"), ct_b64: ct.toString("base64"),
    tag_b64: cipher.getAuthTag().toString("base64") };
}
export function unsealDeviceKey(sealed, identitySecret64, identityPub32) {
  const privRaw = ed25519SecretToX25519(identitySecret64);
  const pubRaw = ed25519PubToX25519(identityPub32);
  const shared = diffieHellman({
    privateKey: x25519PrivKeyObj(privRaw, pubRaw),
    publicKey: x25519PubKeyObj(Buffer.from(sealed.epk_b64, "base64")) });
  const decipher = createDecipheriv("aes-256-gcm",
    sealKeyFromShared(shared, Buffer.from(sealed.salt_b64, "base64")),
    Buffer.from(sealed.nonce_b64, "base64"));
  decipher.setAuthTag(Buffer.from(sealed.tag_b64, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(sealed.ct_b64, "base64")),
    decipher.final()]);
}
export function loadDeviceKey(ident) {
  const stored = readJson(DEVICE_KEY_FILE);
  if (stored.device_key_b64) {
    return new Uint8Array(Buffer.from(stored.device_key_b64, "base64"));
  }
  if (stored.sealed_device_key) {
    if (!ident.private_key_b64 || !ident.public_key_b64) {
      throw new NLError("device key is sealed but identity key material missing", 3);
    }
    const key = unsealDeviceKey(stored.sealed_device_key,
      Buffer.from(ident.private_key_b64, "base64"),
      Buffer.from(ident.public_key_b64, "base64"));
    return new Uint8Array(key);
  }
  throw new NLError("device-key file has neither raw nor sealed key", 3);
}
export const withTimeout = (p, ms, label) => {
  let timer;
  const timeout = new Promise((_, rej) => {
    timer = setTimeout(() => rej(new NLError(`${label} timeout ${ms}ms`, 7)), ms);
    timer.unref?.();
  });
  return Promise.race([Promise.resolve(p), timeout])
    .finally(() => clearTimeout(timer));
};
async function unwrap(x, label, ms = 180000) {
  let r = await withTimeout(x, ms, label);
  if (r && typeof r.result === "function" && !("value" in r) && !("error" in r)) {
    r = await withTimeout(r.result(), ms, label + ".result()");
  }
  if (r && r.value && typeof r.value.result === "function") {
    return await withTimeout(r.value.result(), ms, label + ".value.result()");
  }
  return r;
}
function throwOnError(r, label) {
  if (r && r.error) {
    const msg = String(r.error.message || "").slice(0, 300);
    let exit = 7;
    if (/name.?conflict|already exists|duplicated entry|overwritten/i.test(msg)
        || r.error.code === 409) exit = 5;
    if (/quota|not enough|insufficient/i.test(msg)) exit = 8;
    if (/unauthor|forbidden|401|403/i.test(msg)) exit = 3;
    throw new NLError(`${label} failed (code ${r.error.code}): ${msg}`, exit, r.error.code);
  }
  return r;
}

// Fail-closed canary: pinned assets must match MANIFEST.sha256 exactly.
export function verifyPinnedAssets() {
  const manifestPath = path.join(WEB_DIR, "MANIFEST.sha256");
  if (!fs.existsSync(manifestPath)) {
    throw new NLError(`canary: manifest missing at ${manifestPath}`, 6);
  }
  const lines = fs.readFileSync(manifestPath, "utf8").trim().split("\n");
  let checked = 0;
  for (const line of lines) {
    const m = line.match(/^([0-9a-f]{64})\s+(.+)$/);
    if (!m) continue;
    const file = path.join(WEB_DIR, m[2].trim());
    if (!fs.existsSync(file)) throw new NLError(`canary: pinned asset missing ${m[2]}`, 6);
    const hash = createHash("sha256").update(fs.readFileSync(file)).digest("hex");
    if (hash !== m[1]) throw new NLError(`canary: hash mismatch for ${m[2]} — refusing to run`, 6);
    checked++;
  }
  if (checked === 0) throw new NLError("canary: manifest empty", 6);
  return checked;
}

export async function renewToken(tok, deviceId) {
  const body = { renew_token: tok.renew_token };
  if (deviceId) body.device_id = deviceId;
  let lastStatus = null;
  for (let attempt = 0; attempt < 4; attempt++) {
    const res = await fetch("https://api.nordlocker.com/v1/users/tokens/renew", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-NordLocker-Client": `platform="web", version="${PINNED_WEB_VERSION}", os="Linux", browser="Chrome 143"`,
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        Origin: "https://cloud.nordlocker.com",
        Referer: "https://cloud.nordlocker.com/",
      },
      body: JSON.stringify(body),
    });
    lastStatus = res.status;
    if (res.status === 429) { await sleep(5000 * (attempt + 1) ** 2); continue; }
    if (!res.ok) {
      throw new NLError(`token renewal failed HTTP ${res.status} — MFA re-login may be required`, 3);
    }
    const data = await res.json();
    writeJson600(TOKEN_FILE, data);
    return data;
  }
  throw new NLError(`token renewal rate-limited (HTTP ${lastStatus})`, 3);
}

class Result {
  #inner;
  constructor(inner) { this.#inner = inner; }
  get value() { if ("value" in this.#inner) return this.#inner.value; }
  get error() { if ("error" in this.#inner) return this.#inner.error; }
  static fromValue(v) { return new Result({ value: v }); }
  static fromError(e) { return new Result({ error: e }); }
}
class ProgressListener {
  constructor(fn) { this.fn = fn; }
  onProgress(p) { try { this.fn && this.fn(p); } catch {} }
}

// Reader over a fill(position, buf) callback; tracks read sizes for stats.
export class CallbackReader {
  constructor(core, size, fill, stats) {
    this.core = core; this._size = size; this.fill = fill;
    this.position = 0; this.stats = stats || { reads: [] };
    this.readBuffer = new Uint8Array();
  }
  async read(n) {
    const at = this.position;
    try {
      const alloc = this.core.Utils.allocateSharedBuffer(n);
      const buf = alloc && alloc.value;
      if (!buf) throw new Error(`allocateSharedBuffer(${n}) returned no value`);
      if (this.readBuffer.length !== n) this.readBuffer = buf;
      const filled = await this.fill(at, this.readBuffer, n);
      this.stats.reads.push({ requested: n, at, filled });
      this.position = at + n;
      return Result.fromValue(this.readBuffer);
    } catch (e) {
      const r = e instanceof Error ? `${e.name}: ${e.message}` : String(e);
      return Result.fromError({ message: r,
        code: this.core.ErrorCode ? this.core.ErrorCode.INTERNAL_ERROR : 0 });
    }
  }
  size() { return BigInt(this._size); }
}

// Load the pinned NLCore WASM (canary-verified) with browser shims.
// Shared by NLClient.open() and the interactive login bootstrap.
export async function loadCore({ log = () => {} } = {}) {
  verifyPinnedAssets();
  installBrowserEnv({ worker: false });
  installWorkerShim();
  const m = await import(path.join(WEB_DIR, "assets", VENDOR_ASSET));
  const core = await withTimeout(m.N({
    noInitialRun: true,
    print: (s) => log("[core] " + String(s).slice(0, 300)),
    printErr: (s) => log("[core-err] " + String(s).slice(0, 300)),
  }), 60000, "core init");
  class LoggerSink {
    log(level, a, b, c) {
      const msg = [a, b, c].filter((x) => x !== undefined).map((x) => String(x)).join(" | ");
      log(`[nlcore-log ${level}] ` + msg.slice(0, 500));
    }
  }
  try {
    core.Logger.initialize(new LoggerSink(),
      process.env.NL_DEBUG && core.LoggerLevel?.DEBUG != null
        ? core.LoggerLevel.DEBUG : (core.LoggerLevel?.INFO ?? 0));
  } catch {}
  return core;
}
export { unwrap as unwrapCoreResult, throwOnError as throwOnCoreError };

export class NLClient {
  constructor(core, userRoot, sharedRoot, tok) {
    this.core = core; this.userRoot = userRoot; this.sharedRoot = sharedRoot; this.tok = tok;
  }

  static async open({ log = () => {}, observe = true } = {}) {
    for (const f of [TOKEN_FILE, IDENTITY_FILE, DEVICE_KEY_FILE]) {
      if (!fs.existsSync(f)) throw new NLError(
        `missing state file ${path.basename(f)} in config dir — run the login command first`, 3);
    }
    let tok = readJson(TOKEN_FILE);
    const ident = readJson(IDENTITY_FILE);
    const core = await loadCore({ log });
    if (new Date(tok.expires_at).getTime() < Date.now() + 60000) {
      log("access token expired/near expiry, renewing");
      tok = await renewToken(tok, tok.device_id || null);
    }
    core.Session.setToken(tok.token);
    class SessionObserver {
      nodesUpdated() {}
      accessUpdated() {}
      unauthorized() { log("[event] unauthorized"); }
      backgroundError(e) { log(`[event] backgroundError ${e && e.code} ${String(e && e.message || "").slice(0, 200)}`); }
      invitationsUpdated() {}
    }
    try { core.Session.subscribe(new SessionObserver()); } catch {}
    const deviceKey = loadDeviceKey(ident);
    const derived = core.Session.deriveDeviceId(deviceKey);
    const deviceId = uuidObjToString(derived && derived.value);
    if (tok.device_id !== deviceId) {
      tok = await renewToken(tok, deviceId);
      core.Session.setToken(tok.token);
    }
    const params = {
      identityId: uuidToObj(ident.current_uuid),
      persistentStoragePath: "/cache/nlcore",
      environment: core.Environment.PRODUCTION,
    };
    const unlock = throwOnError(await unwrap(core.Session.unlock(deviceKey, params), "unlock"), "unlock");
    const userRoot = unlock?.value?.userRootJournalId;
    const sharedRoot = unlock?.value?.sharedRootJournalId;
    if (!userRoot) throw new NLError("unlock returned no userRootJournalId", 7);
    const client = new NLClient(core, userRoot, sharedRoot, tok);
    await client.refresh();
    if (observe) {
      try {
        const so = core.Session.startObservingRemote();
        if (so && typeof so.result === "function") {
          await withTimeout(so.result(), 60000, "startObservingRemote");
        }
      } catch (e) { log("startObservingRemote failed: " + String(e && e.message).slice(0, 200)); }
      await sleep(1000);
    }
    return client;
  }

  // For long-lived processes: renew access token before expiry.
  async maybeRenew(log = () => {}) {
    if (new Date(this.tok.expires_at).getTime() > Date.now() + 3600000) return false;
    log("access token near expiry, renewing");
    this.tok = await renewToken(this.tok, this.tok.device_id || null);
    this.core.Session.setToken(this.tok.token);
    return true;
  }

  async refresh() {
    const fr = await unwrap(this.core.Journal.forceRefreshLocalState(), "forceRefreshLocalState", 300000);
    throwOnError(fr, "forceRefreshLocalState");
  }

  async quota() {
    const q = throwOnError(await unwrap(this.core.Session.getQuota(), "getQuota", 60000), "getQuota");
    const v = q.value || {};
    return { used: Number(v.used ?? v.usedBytes ?? 0),
             available: Number(v.available ?? v.availableBytes ?? 0) };
  }

  async listNodes(journalId, parentId) {
    const r = throwOnError(
      await unwrap(this.core.Journal.listNodes(journalId, parentId), "listNodes", 300000),
      "listNodes");
    return (r.value || []).map((n) => this.#nodeInfo(n));
  }

  #nodeInfo(n) {
    return {
      name: n.name,
      nodeType: n.nodeType, // 0=FILE 1=DIR
      isDir: n.nodeType === 1,
      size: n.size != null ? Number(n.size) : null,
      modTime: n.modTime != null ? Number(n.modTime) : null,
      nodeId: n.nodeId,
      nodeIdStr: uuidObjToString(n.nodeId),
      reference: n.reference,
      mountedRoot: n.mountedRoot || null,
      journalId: (n.mountedRoot && n.mountedRoot.journalId) ||
                 (n.reference && n.reference.journalId) || null,
      raw: n,
    };
  }

  // Resolve a /-separated path from user root. Returns {node|null, journalId,
  // parentId} where journalId/parentId address the containing folder.
  async resolvePath(p, { refresh = true } = {}) {
    if (refresh) await this.refresh();
    const parts = String(p || "/").split("/").filter(Boolean);
    let journalId = this.userRoot, parentId = this.userRoot, node = null;
    for (let i = 0; i < parts.length; i++) {
      const nodes = await this.listNodes(journalId, parentId);
      node = nodes.find((n) => n.name === parts[i]) || null;
      if (!node) {
        if (i === parts.length - 1) return { node: null, journalId, parentId, missing: parts[i] };
        throw new NLError(`path not found: /${parts.slice(0, i + 1).join("/")}`, 4);
      }
      if (i < parts.length - 1) {
        if (!node.isDir) throw new NLError(`not a directory: /${parts.slice(0, i + 1).join("/")}`, 4);
        journalId = node.journalId || journalId;
        parentId = node.nodeId;
      }
    }
    return { node, journalId, parentId };
  }

  async list(p = "/", opts = {}) {
    const { node, journalId, parentId } =
      await this.resolvePath(p, { refresh: opts.refresh !== false });
    if (node && !node.isDir) return [node];
    const jid = node ? (node.journalId || journalId) : journalId;
    const pid = node ? node.nodeId : parentId;
    return this.listNodes(jid, pid);
  }

  async mkdir(p, opts = {}) {
    const parts = String(p).split("/").filter(Boolean);
    if (!parts.length) throw new NLError("mkdir: empty path", 2);
    const parentPath = "/" + parts.slice(0, -1).join("/");
    const { node: parent, journalId, parentId } =
      await this.resolvePath(parentPath, { refresh: opts.refresh !== false });
    const jid = parent ? (parent.journalId || journalId) : journalId;
    const pid = parent ? parent.nodeId : parentId;
    return this.mkdirIn(jid, pid, parts.at(-1), opts);
  }

  async mkdirIn(jid, pid, name, opts = {}) {
    const existing = (await this.listNodes(jid, pid)).find((n) => n.name === name);
    if (existing) {
      if (existing.isDir) return existing;
      throw new NLError(`mkdir: file exists at ${name}`, 5);
    }
    const tx = this.core.Journal.addNode(
      { journalId: jid, name, parentId: pid }, undefined);
    const res = throwOnError(await withTimeout(tx.result(), 120000, "mkdir"), "mkdir");
    if (opts.refreshAfter !== false) await this.refresh();
    return this.#nodeInfo(res.value);
  }

  // Upload via CallbackReader. opts: {onProgress, stats, cancelAfterMs,
  // cancelWhen(progress, reader)->bool}. Returns {node, stats, cancelled}.
  async uploadReader(destPath, size, fill, opts = {}) {
    const parts = String(destPath).split("/").filter(Boolean);
    if (!parts.length) throw new NLError("upload: empty destination", 2);
    const parentPath = "/" + parts.slice(0, -1).join("/");
    let jid, pid;
    if (opts.parent) { ({ journalId: jid, parentId: pid } = opts.parent); }
    else {
      const { node: parent, journalId, parentId } =
        await this.resolvePath(parentPath, { refresh: opts.refresh !== false });
      jid = parent ? (parent.journalId || journalId) : journalId;
      pid = parent ? parent.nodeId : parentId;
    }
    const existing = opts.skipExistingCheck ? null
      : (await this.listNodes(jid, pid)).find((n) => n.name === parts.at(-1));
    if (existing && !opts.allowExisting) {
      throw new NLError(`upload: destination exists ${destPath} (copy semantics: no overwrite)`, 5);
    }
    const stats = opts.stats || { reads: [], progress: [] };
    const reader = new CallbackReader(this.core, size, fill, stats);
    const tx = this.core.Journal.addNode(
      { journalId: jid, name: parts.at(-1), parentId: pid },
      { content: reader, thumbnail: Promise.resolve(undefined) });
    let cancelled = false;
    try {
      tx.attachProgressListener(new ProgressListener((p) => {
        stats.progress.push(p);
        if (opts.onProgress) opts.onProgress(p);
        if (!cancelled && opts.cancelWhen && opts.cancelWhen(p, reader)) {
          cancelled = true;
          try { tx.cancel(); } catch {}
        }
      }));
    } catch {}
    let cancelTimer = null;
    if (opts.cancelAfterMs) {
      cancelTimer = setTimeout(() => { cancelled = true; try { tx.cancel(); } catch {} },
        opts.cancelAfterMs);
    }
    const t0 = Date.now();
    let res;
    try {
      res = await withTimeout(tx.result(), opts.timeoutMs || 3600000, "upload");
    } finally { if (cancelTimer) clearTimeout(cancelTimer); }
    stats.elapsedMs = Date.now() - t0;
    stats.cancelled = cancelled;
    if (res && res.error) {
      if (cancelled) return { node: null, stats, cancelled: true, error: res.error };
      throwOnError(res, "upload");
    }
    if (opts.refreshAfter !== false) await this.refresh();
    return { node: res.value ? this.#nodeInfo(res.value) : null, stats, cancelled };
  }

  async uploadFile(localPath, destPath, opts = {}) {
    const st = fs.statSync(localPath);
    const fd = fs.openSync(localPath, "r");
    try {
      return await this.uploadReader(destPath, st.size, (at, buf, n) => {
        const want = Math.min(n, Math.max(0, st.size - at));
        if (want > 0) fs.readSync(fd, buf, 0, want, at);
        return want;
      }, opts);
    } finally { fs.closeSync(fd); }
  }

  // Download to a sink callback(chunk)->void; returns {bytes, chunks, stats}.
  async downloadToSink(p, sink, opts = {}) {
    const { node } = await this.resolvePath(p);
    if (!node) throw new NLError(`download: not found ${p}`, 4);
    if (node.isDir) throw new NLError(`download: is a directory ${p}`, 2);
    return this.downloadNodeToSink(node, sink, opts);
  }

  async downloadNodeToSink(node, sink, opts = {}) {
    const ref = node.mountedRoot || node.reference;
    const stats = opts.stats || { chunks: [], progress: [] };
    let total = 0;
    const core = this.core;
    const writer = {
      async write(chunk) {
        try {
          const buf = Buffer.from(chunk);
          total += buf.length;
          stats.chunks.push(buf.length);
          await sink(buf);
          return { value: null };
        } catch (e) {
          return { error: { message: String(e && e.message || e),
            code: core.ErrorCode ? core.ErrorCode.INTERNAL_ERROR : 0 } };
        }
      },
      close() {},
    };
    const tx = this.core.Journal.downloadContent(ref, writer);
    try {
      tx.attachProgressListener(new ProgressListener((p) => {
        stats.progress.push(p);
        if (opts.onProgress) opts.onProgress(p);
      }));
    } catch {}
    const t0 = Date.now();
    const res = await withTimeout(tx.result(), opts.timeoutMs || 3600000, "download");
    stats.elapsedMs = Date.now() - t0;
    throwOnError(res, "download");
    return { bytes: total, stats };
  }

  async downloadFile(p, localPath, opts = {}) {
    const fd = fs.openSync(localPath, "w");
    try {
      return await this.downloadToSink(p, (buf) => fs.writeSync(fd, buf), opts);
    } finally { fs.closeSync(fd); }
  }

  async rename(p, newName, opts = {}) {
    if (!newName || newName.includes("/")) throw new NLError("rename: bad new name", 2);
    const { node, journalId, parentId } =
      await this.resolvePath(p, { refresh: opts.refresh !== false });
    if (!node) throw new NLError(`rename: not found ${p}`, 4);
    return this.moveNode(node, journalId, parentId, newName, opts);
  }

  // Move/rename a resolved node to (destJournalId, destParentId, newName).
  async moveNode(node, destJournalId, destParentId, newName, opts = {}) {
    const destination = { name: newName, parentId: destParentId, journalId: destJournalId };
    const tx = node.mountedRoot
      ? this.core.Journal.updateMountedNode(node.reference, node.mountedRoot, destination, undefined)
      : this.core.Journal.updateNode(node.reference, destination, undefined);
    const res = throwOnError(await withTimeout(tx.result(), 120000, "move"), "move");
    if (opts.refreshAfter !== false) await this.refresh();
    return res.value ? this.#nodeInfo(res.value) : null;
  }

  // --- scoped prune: soft delete only ------------------------------------
  // Trash introspection (read-only). Entries carry no node reference, so
  // callers cannot hard-delete or restore through this surface.
  async listSoftDeleted() {
    const r = throwOnError(
      await unwrap(this.core.Journal.listSoftDeletedNodes(),
        "listSoftDeletedNodes", 120000),
      "listSoftDeletedNodes");
    return (r.value || []).map((e) => ({
      name: e.node?.name ?? null,
      isDir: e.node?.nodeType === 1,
      size: e.node?.size != null ? Number(e.node.size) : null,
      nodeIdStr: uuidObjToString(e.node?.nodeId),
      deletedAt: e.deletedAt != null ? Number(e.deletedAt) : null,
      expiresAt: e.expiresAt != null ? Number(e.expiresAt) : null,
    }));
  }

  async trashSize() {
    const r = throwOnError(
      await unwrap(this.core.Journal.softDeletedNodesStorageSize(),
        "softDeletedNodesStorageSize", 120000),
      "softDeletedNodesStorageSize");
    return Number(r.value ?? 0);
  }

  // Soft-delete a dated archive set (or a path inside one). The scope guard
  // in lib/prune.mjs refuses everything outside
  // <configured prune root>/<YYYY-MM-DD>/... before any core call.
  // Folder-delete recursion in the core is untested, so the tree is walked
  // and every node deleted individually, deepest first (files, then
  // subfolders, then the set folder). Soft delete only: nodes land in the
  // 30-day trash and still count against quota until expiry.
  //
  // opts: {dryRun, roots, testRoot, maxNodes, refresh, refreshAfter, onProgress}
  // Returns {path, kind, date, dryRun, entries: [{path,isDir,size}],
  //          fileCount, dirCount, totalBytes, deletedCount}.
  // On a mid-tree failure it stops and throws, with err.deletedSoFar set;
  // re-running is safe (already-deleted nodes are gone from listings).
  async softDeleteNode(p, opts = {}) {
    const { root, kind, date, path } = assertPruneScope(p,
      { roots: opts.roots || [], testRoot: opts.testRoot });
    const { node, journalId } =
      await this.resolvePath(path, { refresh: opts.refresh !== false });
    if (!node) throw new NLError(`softDelete: not found ${path}`, 4);
    const plan = await planTreeDelete(path, node, async (dirNode) => {
      const jid = dirNode.journalId || journalId;
      return this.listNodes(jid, dirNode.nodeId);
    }, { maxNodes: opts.maxNodes ?? 100000 });
    const summary = {
      path, root, kind, date, dryRun: !!opts.dryRun,
      entries: plan.entries.map(({ path: ep, isDir, size }) =>
        ({ path: ep, isDir, size })),
      fileCount: plan.fileCount, dirCount: plan.dirCount,
      totalBytes: plan.totalBytes, deletedCount: 0,
    };
    if (opts.dryRun) return summary;
    const SOFT = this.core.DeletionType?.SOFT ?? 0;
    for (const entry of plan.entries) {
      try {
        const tx = this.core.Journal.deleteNode(entry.node.reference, SOFT);
        throwOnError(await withTimeout(tx.result(), 120000, "deleteNode"),
          "deleteNode");
      } catch (e) {
        e.deletedSoFar = summary.deletedCount;
        e.failedPath = entry.path;
        throw e;
      }
      summary.deletedCount++;
      if (opts.onProgress) opts.onProgress(entry, summary.deletedCount);
    }
    if (opts.refreshAfter !== false) await this.refresh();
    return summary;
  }

  loginStatus() {
    return {
      tokenExpiresAt: this.tok.expires_at,
      renewExpiresAt: this.tok.renew_expires_at,
      deviceBound: !!this.tok.device_id,
      pinnedWebVersion: PINNED_WEB_VERSION,
      home: NL_HOME_DIR,
    };
  }
}
