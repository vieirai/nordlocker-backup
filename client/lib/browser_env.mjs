// Browser-environment shims for running the NLCore Emscripten glue in Node.
// Used on the main thread and inside each em-pthread worker.
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { createHash, randomUUID } from "node:crypto";

export const NL_HOME_DIR = process.env.NL_HOME || path.join(os.homedir(), ".local/share/nordlocker-backup");
// Pinned Nord web assets live here (fetched on first run, hash-verified;
// never shipped in the image/repo). Layout: $NL_WEB_DIR/assets/<files> +
// $NL_WEB_DIR/MANIFEST.sha256.
export const WEB_DIR = process.env.NL_WEB_DIR || path.join(NL_HOME_DIR, "web");
// Redacted network log (method/host/path/status/bodyBytes only; never query
// strings, headers, or bodies). Tests/CLI read this for chunking stats.
export const netLog = [];
export function recordNet(entry) { netLog.push({ t: Date.now(), ...entry }); }
export const OPFS_ROOT = process.env.NL_OPFS_ROOT || path.join(NL_HOME_DIR, "opfs");
const DEBUG = !!process.env.NL_DEBUG;
export const dbg = (...a) => { if (DEBUG) console.log(...a); };

// ---------- OPFS over fs ----------
class SyncAccessHandle {
  constructor(filePath) {
    this._path = filePath;
    if (!fs.existsSync(filePath)) fs.writeFileSync(filePath, "");
    this._fd = fs.openSync(filePath, "r+");
  }
  _view(buffer) {
    if (buffer instanceof ArrayBuffer) return new Uint8Array(buffer);
    if (ArrayBuffer.isView(buffer)) return new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    throw new TypeError("unsupported buffer");
  }
  read(buffer, options = {}) {
    const view = this._view(buffer);
    return fs.readSync(this._fd, view, 0, view.byteLength, options.at ?? 0);
  }
  write(buffer, options = {}) {
    const view = this._view(buffer);
    return fs.writeSync(this._fd, view, 0, view.byteLength, options.at ?? 0);
  }
  truncate(size) { fs.ftruncateSync(this._fd, size); }
  getSize() { return fs.fstatSync(this._fd).size; }
  flush() { fs.fsyncSync(this._fd); }
  close() { try { fs.closeSync(this._fd); } catch {} }
}

class FileHandle {
  constructor(filePath, name) { this._path = filePath; this.name = name; this.kind = "file"; }
  async createSyncAccessHandle() { return new SyncAccessHandle(this._path); }
  async getFile() {
    const data = fs.readFileSync(this._path);
    const st = fs.statSync(this._path);
    return new File([data], this.name, { lastModified: st.mtimeMs });
  }
  async createWritable(options = {}) {
    const filePath = this._path;
    if (!fs.existsSync(filePath)) fs.writeFileSync(filePath, "");
    const fd = fs.openSync(filePath, "r+");
    if (!options.keepExistingData) fs.ftruncateSync(fd, 0);
    let pos = 0;
    const toBuf = (d) => {
      if (typeof d === "string") return Buffer.from(d);
      if (d instanceof ArrayBuffer) return Buffer.from(new Uint8Array(d));
      if (ArrayBuffer.isView(d)) return Buffer.from(d.buffer, d.byteOffset, d.byteLength);
      if (d instanceof Blob) return null; // handled async below
      return Buffer.from(d);
    };
    return {
      async write(data) {
        if (data && typeof data === "object" && "type" in data) {
          if (data.type === "seek") { pos = data.position; return; }
          if (data.type === "truncate") { fs.ftruncateSync(fd, data.size); return; }
          if (data.type === "write") {
            if (data.position != null) pos = data.position;
            data = data.data;
          }
        }
        let buf = toBuf(data);
        if (buf === null) buf = Buffer.from(await data.arrayBuffer());
        fs.writeSync(fd, buf, 0, buf.byteLength, pos);
        pos += buf.byteLength;
      },
      async seek(position) { pos = position; },
      async truncate(size) { fs.ftruncateSync(fd, size); },
      async close() { try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); } },
      async abort() { try { fs.closeSync(fd); } catch {} },
    };
  }
  async isSameEntry(other) { return other && other._path === this._path; }
  async queryPermission() { return "granted"; }
  async requestPermission() { return "granted"; }
}

class DirHandle {
  constructor(dirPath, name) { this._path = dirPath; this.name = name; this.kind = "directory"; }
  async getDirectoryHandle(name, options = {}) {
    const p = path.join(this._path, name);
    if (!fs.existsSync(p)) {
      if (!options.create) { throw new DOMException("not found", "NotFoundError"); }
      fs.mkdirSync(p, { recursive: true });
    }
    return new DirHandle(p, name);
  }
  async getFileHandle(name, options = {}) {
    const p = path.join(this._path, name);
    if (!fs.existsSync(p)) {
      if (!options.create) { throw new DOMException("not found", "NotFoundError"); }
      fs.mkdirSync(this._path, { recursive: true });
      fs.writeFileSync(p, "");
    }
    return new FileHandle(p, name);
  }
  async removeEntry(name, options = {}) {
    fs.rmSync(path.join(this._path, name), { recursive: !!options.recursive, force: true });
  }
  async resolve(handle) {
    if (!handle || !handle._path) return null;
    const rel = path.relative(this._path, handle._path);
    if (rel.startsWith("..")) return null;
    return rel === "" ? [] : rel.split(path.sep);
  }
  async *entries() {
    for (const name of fs.readdirSync(this._path)) {
      const p = path.join(this._path, name);
      yield [name, fs.statSync(p).isDirectory() ? new DirHandle(p, name) : new FileHandle(p, name)];
    }
  }
  async *keys() { for await (const [k] of this.entries()) yield k; }
  async *values() { for await (const [, v] of this.entries()) yield v; }
  [Symbol.asyncIterator]() { return this.entries(); }
  async isSameEntry(other) { return other && other._path === this._path; }
  async queryPermission() { return "granted"; }
  async requestPermission() { return "granted"; }
}

// ---------- Web Locks over fs (shared across threads/processes) ----------
const LOCKS_DIR = path.join(OPFS_ROOT, ".web-locks");
function lockDirFor(name) {
  return path.join(LOCKS_DIR, createHash("sha256").update(name).digest("hex").slice(0, 32));
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function tryAcquire(name) {
  fs.mkdirSync(LOCKS_DIR, { recursive: true });
  const dir = lockDirFor(name);
  try {
    fs.mkdirSync(dir);
  } catch (e) {
    if (e.code !== "EEXIST") throw e;
    // Stale check: owner pid dead, or pid reused by a different process
    // (container restart: pids collide across instances, so also compare
    // /proc starttime). Locks left by a previous container instance must
    // not block unlock forever (observed in production use).
    try {
      const owner = JSON.parse(fs.readFileSync(path.join(dir, "owner.json"), "utf8"));
      let alive = true;
      try { process.kill(owner.pid, 0); } catch { alive = false; }
      if (alive && owner.procStart) {
        try {
          const stat = fs.readFileSync(`/proc/${owner.pid}/stat`, "utf8");
          const start = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
          if (start !== owner.procStart) alive = false;
        } catch { alive = false; }
      }
      if (!alive) { fs.rmSync(dir, { recursive: true, force: true }); return tryAcquire(name); }
    } catch {}
    return null;
  }
  const token = randomUUID();
  let procStart = null;
  try {
    const stat = fs.readFileSync(`/proc/${process.pid}/stat`, "utf8");
    procStart = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
  } catch {}
  fs.writeFileSync(path.join(dir, "owner.json"),
    JSON.stringify({ pid: process.pid, token, name, procStart }));
  return () => {
    try {
      const owner = JSON.parse(fs.readFileSync(path.join(dir, "owner.json"), "utf8"));
      if (owner.token === token) fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  };
}
const locksShim = {
  async request(name, optionsOrCb, maybeCb) {
    let options = {}, cb = optionsOrCb;
    if (typeof optionsOrCb === "object") { options = optionsOrCb; cb = maybeCb; }
    let release = await tryAcquire(name);
    if (!release) {
      if (options.ifAvailable) return cb(null);
      while (!release) {
        if (options.signal?.aborted) throw options.signal.reason || new Error("aborted");
        await sleep(40);
        release = await tryAcquire(name);
      }
    }
    dbg("[locks] acquired", name);
    try {
      return await cb({ name, mode: options.mode || "exclusive" });
    } finally {
      release();
      dbg("[locks] released", name);
    }
  },
  async query() { return { held: [], pending: [] }; },
};

// ---------- fetch / XHR ----------
const realFetch = globalThis.fetch.bind(globalThis);
function wrapFetch() {
  globalThis.fetch = async (url, opts = {}) => {
    const u = String(url && url.url ? url.url : url);
    const method = (opts && opts.method) || (url && url.method) || "GET";
    let hostPath = u;
    try { const parsed = new URL(u); hostPath = parsed.host + parsed.pathname; } catch {}
    if (u.includes(".wasm")) {
      const base = path.basename(new URL(u, "https://cloud.nordlocker.com").pathname);
      const local = path.join(WEB_DIR, "assets", base);
      dbg("[fetch] wasm local", base);
      const data = fs.readFileSync(local);
      return new Response(data, { status: 200, headers: { "Content-Type": "application/wasm" } });
    }
    const bodyBytes = opts && opts.body != null
      ? (typeof opts.body === "string" ? opts.body.length
        : opts.body.byteLength ?? opts.body.length ?? "?") : 0;
    dbg("[fetch]", new Date().toISOString(), method, hostPath.slice(0, 140), "bodyBytes:", bodyBytes);
    const t0 = Date.now();
    try {
      const res = await realFetch(url, opts);
      dbg("[fetch] ->", res.status, hostPath.slice(0, 100));
      recordNet({ kind: "fetch", method, hostPath: hostPath.slice(0, 140),
        bodyBytes: typeof bodyBytes === "number" ? bodyBytes : null,
        status: res.status, ms: Date.now() - t0 });
      return res;
    } catch (e) {
      dbg("[fetch] error", hostPath.slice(0, 100), String(e && e.message).slice(0, 200));
      throw e;
    }
  };
}

function hostPathOf(u) {
  try { const p = new URL(String(u)); return p.host + p.pathname; }
  catch { return String(u).split("?")[0].slice(0, 140); }
}

class XMLHttpRequestShim {
  constructor() {
    this.headers = {};
    this._listeners = {};
    const self = this;
    this.upload = {
      onprogress: null, onload: null, onerror: null, onloadstart: null, onloadend: null,
      addEventListener(type, fn) { (self._listeners["upload:" + type] ||= []).push(fn); },
      removeEventListener(type, fn) {
        self._listeners["upload:" + type] = (self._listeners["upload:" + type] || []).filter((f) => f !== fn);
      },
    };
    this.readyState = 0;
    this.status = 0;
    this.statusText = "";
    this.responseText = "";
    this.response = null;
    this.responseType = "";
    this.withCredentials = false;
    this.timeout = 0;
  }
  addEventListener(type, fn) { (this._listeners[type] ||= []).push(fn); }
  removeEventListener(type, fn) {
    this._listeners[type] = (this._listeners[type] || []).filter((f) => f !== fn);
  }
  _fire(type, ev = {}) {
    const event = { type, target: this, currentTarget: this, ...ev };
    try { this["on" + type]?.(event); } catch (e) { dbg("[xhr] handler error", type, String(e && e.message).slice(0, 200)); }
    for (const fn of [...(this._listeners[type] || [])]) {
      try { fn(event); } catch (e) { dbg("[xhr] listener error", type, String(e && e.message).slice(0, 200)); }
    }
  }
  _fireUpload(type, ev = {}) {
    const event = { type, target: this.upload, currentTarget: this.upload, ...ev };
    try { this.upload["on" + type]?.(event); } catch {}
    for (const fn of [...(this._listeners["upload:" + type] || [])]) {
      try { fn(event); } catch {}
    }
  }
  open(method, url, async = true) {
    this._method = method; this._url = url; this._async = async; this.readyState = 1;
    this._fire("readystatechange");
  }
  setRequestHeader(k, v) { this.headers[k] = v; }
  overrideMimeType() {}
  getAllResponseHeaders() { return this._respHeaders || ""; }
  getResponseHeader(k) { return this._respHeaderMap?.get(k.toLowerCase()) ?? null; }
  abort() { this._abort?.abort(); this._fire("abort"); this._fire("loadend"); }
  send(body) {
    this._abort = new AbortController();
    const opts = { method: this._method, headers: this.headers, signal: this._abort.signal };
    if (body != null && this._method !== "GET" && this._method !== "HEAD") opts.body = body;
    const bodyBytes = body != null
      ? (typeof body === "string" ? body.length : body.byteLength ?? body.length ?? body.size ?? "?") : 0;
    this._t0 = Date.now();
    dbg("[xhr]", new Date().toISOString(), this._method, hostPathOf(this._url), "bodyBytes:", bodyBytes,
      "responseType:", this.responseType || "(text)");
    this._fire("loadstart");
    this._fireUpload("loadstart", { loaded: 0, total: typeof bodyBytes === "number" ? bodyBytes : 0, lengthComputable: true });
    realFetch(this._url, opts).then(async (res) => {
      this.status = res.status;
      this.statusText = res.statusText || "";
      this._respHeaderMap = new Map();
      const lines = [];
      res.headers.forEach((v, k) => { lines.push(`${k}: ${v}`); this._respHeaderMap.set(k.toLowerCase(), v); });
      this._respHeaders = lines.join("\r\n");
      this.readyState = 2; this._fire("readystatechange");
      if (typeof bodyBytes === "number" && bodyBytes > 0) {
        this._fireUpload("progress", { loaded: bodyBytes, total: bodyBytes, lengthComputable: true });
        this._fireUpload("load", { loaded: bodyBytes, total: bodyBytes, lengthComputable: true });
        this._fireUpload("loadend", { loaded: bodyBytes, total: bodyBytes, lengthComputable: true });
      }
      if (this.responseType === "arraybuffer") this.response = await res.arrayBuffer();
      else if (this.responseType === "blob") this.response = await res.blob();
      else if (this.responseType === "json") { this.responseText = await res.text(); try { this.response = JSON.parse(this.responseText); } catch {} }
      else { this.responseText = await res.text(); this.response = this.responseText; }
      this.readyState = 3; this._fire("readystatechange");
      const respBytes = this.response && this.response.byteLength != null
        ? this.response.byteLength : (this.responseText || "").length;
      this._fire("progress", { loaded: respBytes, total: respBytes, lengthComputable: true });
      this.readyState = 4;
      dbg("[xhr] ->", this.status, hostPathOf(this._url), "respBytes:", respBytes);
      recordNet({ kind: "xhr", method: this._method, hostPath: hostPathOf(this._url),
        bodyBytes: typeof bodyBytes === "number" ? bodyBytes : null,
        respBytes, status: this.status, ms: Date.now() - this._t0 });
      this._fire("readystatechange");
      this._fire("load");
      this._fire("loadend");
    }).catch((e) => {
      this.readyState = 4;
      dbg("[xhr] error", hostPathOf(this._url), String(e && e.message).slice(0, 200));
      this._fire("readystatechange");
      this._fire(e && e.name === "AbortError" ? "abort" : "error", { error: e });
      this._fire("loadend");
    });
  }
}

// ---------- storage ----------
function memStorage() {
  const m = new Map();
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, String(v)),
    removeItem: (k) => m.delete(k),
    clear: () => m.clear(),
    key: (i) => [...m.keys()][i] ?? null,
    get length() { return m.size; },
  };
}

export function installBrowserEnv({ worker = false } = {}) {
  fs.mkdirSync(OPFS_ROOT, { recursive: true, mode: 0o700 });
  const storage = {
    getDirectory: async () => new DirHandle(OPFS_ROOT, ""),
    estimate: async () => ({ usage: 0, quota: 1 << 30 }),
    persist: async () => true,
    persisted: async () => true,
  };
  const nav = {
    userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
    appVersion: "5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
    platform: "Linux x86_64",
    language: "en-GB",
    languages: ["en-GB", "en"],
    hardwareConcurrency: parseInt(process.env.NL_THREADS || "4", 10),
    onLine: true,
    storage,
    locks: locksShim,
    clipboard: { writeText: async () => {}, readText: async () => "" },
    permissions: { query: async () => ({ state: "granted", addEventListener() {} }) },
    userAgentData: { brands: [{ brand: "Chromium", version: "143" }], mobile: false, platform: "Linux" },
  };
  try { Object.defineProperty(globalThis, "navigator", { value: nav, configurable: true }); }
  catch { globalThis.navigator = nav; }

  globalThis.self = globalThis;
  globalThis.XMLHttpRequest = XMLHttpRequestShim;
  wrapFetch();

  if (worker) {
    globalThis.name = "em-pthread";
    globalThis.WorkerGlobalScope = class WorkerGlobalScope {};
    globalThis.DedicatedWorkerGlobalScope = class DedicatedWorkerGlobalScope extends globalThis.WorkerGlobalScope {};
    globalThis.location = new URL("https://cloud.nordlocker.com/assets/nlcore.5.11.9-D2eH713qApZ8SffCVrT_.js");
    globalThis.importScripts = () => { throw new Error("importScripts unsupported"); };
    return;
  }

  globalThis.name = "";
  globalThis.window = globalThis;
  globalThis.location = new URL("https://cloud.nordlocker.com/");
  const el = () => new Proxy(function () {}, {
    get: (t, p) => {
      if (p === "style") return {};
      if (p === Symbol.toPrimitive) return () => "";
      if (p === "length") return 0;
      if (p === "classList") return { add() {}, remove() {}, toggle() {}, contains: () => false };
      return el();
    },
    apply: () => el(),
  });
  globalThis.document = {
    createElement: () => el(), createElementNS: () => el(),
    createDocumentFragment: () => el(), createTextNode: () => el(),
    documentElement: el(), head: el(), body: el(),
    querySelectorAll: () => [], querySelector: () => null,
    getElementsByTagName: () => [], getElementById: () => null,
    addEventListener() {}, removeEventListener() {},
    cookie: "", title: "", visibilityState: "visible", hidden: false,
    fonts: { add() {}, delete() {}, check: () => true, load: async () => [] },
  };
  globalThis.localStorage = memStorage();
  globalThis.sessionStorage = memStorage();
  globalThis.matchMedia = () => ({ matches: false, media: "", addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
  globalThis.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
  globalThis.IntersectionObserver = globalThis.ResizeObserver;
  globalThis.MutationObserver = globalThis.ResizeObserver;
  globalThis.requestAnimationFrame = (cb) => setTimeout(() => cb(Date.now()), 0);
  globalThis.cancelAnimationFrame = clearTimeout;
  globalThis.requestIdleCallback = (cb) => setTimeout(() => cb({ didTimeout: false, timeRemaining: () => 50 }), 0);
  globalThis.cancelIdleCallback = clearTimeout;
  globalThis.getComputedStyle = () => ({ getPropertyValue: () => "" });
  globalThis.customElements = { define() {}, get: () => undefined, whenDefined: async () => {}, upgrade() {} };
  globalThis.innerWidth = 1280; globalThis.innerHeight = 800; globalThis.devicePixelRatio = 1;
  globalThis.screen = { width: 1280, height: 800, availWidth: 1280, availHeight: 800 };
  globalThis.history = { pushState() {}, replaceState() {}, back() {}, forward() {}, state: null };
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  globalThis.dispatchEvent = () => true;
  globalThis.scrollTo = () => {};
  globalThis.alert = () => {};
  for (const n of ["HTMLElement", "Element", "Node", "Event", "CustomEvent", "MouseEvent",
    "KeyboardEvent", "FocusEvent", "SVGElement", "HTMLInputElement", "HTMLAnchorElement",
    "HTMLCanvasElement", "DocumentFragment", "Text", "Comment", "DOMParser", "XMLSerializer",
    "FileReader", "Image", "Audio", "OffscreenCanvas", "Notification", "SharedWorker"]) {
    if (!(n in globalThis)) { try { globalThis[n] = class {}; } catch {} }
  }
  if (!globalThis.Event) globalThis.Event = class Event { constructor(type) { this.type = type; } };
}
