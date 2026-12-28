// Browser-environment shims for running the NLCore Emscripten glue in Node.
// Used on the main thread and inside each em-pthread worker.
//
// This file is the untyped Nord/browser boundary: the proprietary NLCore
// glue (fetched at runtime) probes and calls these globals without any
// static contract, so the shim shapes below model only what we install,
// not the full DOM. Globals are assigned through one typed helper
// (`globalThis as Record<string, unknown>`) instead of pretending the
// shims satisfy the DOM lib types.
import * as fs from "node:fs";
import * as path from "node:path";
import * as os from "node:os";
import { createHash, randomUUID } from "node:crypto";

export const NL_HOME_DIR: string = process.env.NL_HOME || path.join(os.homedir(), ".local/share/nordlocker-backup");
// Pinned Nord web assets live here (fetched on first run, hash-verified;
// never shipped in the image/repo). Layout: $NL_WEB_DIR/assets/<files> +
// $NL_WEB_DIR/MANIFEST.sha256.
export const WEB_DIR: string = process.env.NL_WEB_DIR || path.join(NL_HOME_DIR, "web");
// Redacted network log (method/host/path/status/bodyBytes only; never query
// strings, headers, or bodies). Tests/CLI read this for chunking stats.
export interface NetLogEntry {
  t: number; kind: string; method?: string; hostPath?: string;
  bodyBytes?: number | null; respBytes?: number; status?: number; ms?: number;
}
export type NetLogInput = Omit<NetLogEntry, "t">;
export const netLog: NetLogEntry[] = [];
export function recordNet(entry: NetLogInput): void { netLog.push({ t: Date.now(), ...entry }); }
export const OPFS_ROOT: string = process.env.NL_OPFS_ROOT || path.join(NL_HOME_DIR, "opfs");
const DEBUG: boolean = !!process.env.NL_DEBUG;
export const dbg: (...args: unknown[]) => void = (...a) => { if (DEBUG) console.log(...a); };

// Single typed escape hatch for installing browser globals. The values are
// our shims, not real DOM objects, so they deliberately do not claim the
// DOM lib types for window/document/navigator/etc.
const g = globalThis as Record<string, unknown>;

// ---------- OPFS over fs ----------
type BufferLike = ArrayBuffer | ArrayBufferView;
interface SyncAccessOptions { at?: number; }

class SyncAccessHandle {
  private _path: string;
  private _fd: number;
  constructor(filePath: string) {
    this._path = filePath;
    if (!fs.existsSync(filePath)) fs.writeFileSync(filePath, "");
    this._fd = fs.openSync(filePath, "r+");
  }
  private _view(buffer: BufferLike): Uint8Array {
    if (buffer instanceof ArrayBuffer) return new Uint8Array(buffer);
    if (ArrayBuffer.isView(buffer)) return new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    throw new TypeError("unsupported buffer");
  }
  read(buffer: BufferLike, options: SyncAccessOptions = {}): number {
    const view = this._view(buffer);
    return fs.readSync(this._fd, view, 0, view.byteLength, options.at ?? 0);
  }
  write(buffer: BufferLike, options: SyncAccessOptions = {}): number {
    const view = this._view(buffer);
    return fs.writeSync(this._fd, view, 0, view.byteLength, options.at ?? 0);
  }
  truncate(size: number): void { fs.ftruncateSync(this._fd, size); }
  getSize(): number { return fs.fstatSync(this._fd).size; }
  flush(): void { fs.fsyncSync(this._fd); }
  close(): void { try { fs.closeSync(this._fd); } catch {} }
}

// Minimal structural view of a handle for isSameEntry/resolve: the glue may
// hand back any object, so only the backing path is assumed.
interface HandleLike { _path?: string; }

type WritableData = string | ArrayBuffer | ArrayBufferView | Blob;
interface WritableWriteParams {
  type: "write" | "seek" | "truncate";
  position?: number; size?: number; data?: WritableData;
}
type WritableChunk = WritableData | WritableWriteParams;
interface WritableShim {
  write(data: WritableChunk): Promise<void>;
  seek(position: number): Promise<void>;
  truncate(size: number): Promise<void>;
  close(): Promise<void>;
  abort(): Promise<void>;
}

class FileHandle {
  readonly _path: string;
  readonly name: string;
  readonly kind = "file" as const;
  constructor(filePath: string, name: string) { this._path = filePath; this.name = name; }
  async createSyncAccessHandle(): Promise<SyncAccessHandle> { return new SyncAccessHandle(this._path); }
  async getFile(): Promise<File> {
    const data = fs.readFileSync(this._path);
    const st = fs.statSync(this._path);
    return new File([data], this.name, { lastModified: st.mtimeMs });
  }
  async createWritable(options: { keepExistingData?: boolean } = {}): Promise<WritableShim> {
    const filePath = this._path;
    if (!fs.existsSync(filePath)) fs.writeFileSync(filePath, "");
    const fd = fs.openSync(filePath, "r+");
    if (!options.keepExistingData) fs.ftruncateSync(fd, 0);
    let pos = 0;
    const toBuf = (d: WritableData): Buffer | null => {
      if (typeof d === "string") return Buffer.from(d);
      if (d instanceof ArrayBuffer) return Buffer.from(new Uint8Array(d));
      if (ArrayBuffer.isView(d)) return Buffer.from(d.buffer as ArrayBuffer, d.byteOffset, d.byteLength);
      if (d instanceof Blob) return null; // handled async below
      return Buffer.from(d as unknown as string); // untyped callers only: original fallthrough
    };
    return {
      async write(data: WritableChunk): Promise<void> {
        if (data && typeof data === "object" && "type" in data) {
          // A Blob also has a `type` (its MIME type); only the three
          // param shapes below match, exactly as before.
          const params = data as WritableWriteParams;
          if (params.type === "seek") { pos = params.position as number; return; }
          if (params.type === "truncate") { fs.ftruncateSync(fd, params.size as number); return; }
          if (params.type === "write") {
            if (params.position != null) pos = params.position;
            data = params.data as WritableData;
          }
        }
        let buf = toBuf(data as WritableData);
        if (buf === null) buf = Buffer.from(await (data as Blob).arrayBuffer());
        fs.writeSync(fd, buf, 0, buf.byteLength, pos);
        pos += buf.byteLength;
      },
      async seek(position: number): Promise<void> { pos = position; },
      async truncate(size: number): Promise<void> { fs.ftruncateSync(fd, size); },
      async close(): Promise<void> { try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); } },
      async abort(): Promise<void> { try { fs.closeSync(fd); } catch {} },
    };
  }
  async isSameEntry(other: HandleLike | null | undefined): Promise<boolean> {
    return (other && other._path === this._path) as boolean; // cast keeps the falsy return
  }
  async queryPermission(): Promise<PermissionState> { return "granted"; }
  async requestPermission(): Promise<PermissionState> { return "granted"; }
}

class DirHandle {
  readonly _path: string;
  readonly name: string;
  readonly kind = "directory" as const;
  constructor(dirPath: string, name: string) { this._path = dirPath; this.name = name; }
  async getDirectoryHandle(name: string, options: { create?: boolean } = {}): Promise<DirHandle> {
    const p = path.join(this._path, name);
    if (!fs.existsSync(p)) {
      if (!options.create) { throw new DOMException("not found", "NotFoundError"); }
      fs.mkdirSync(p, { recursive: true });
    }
    return new DirHandle(p, name);
  }
  async getFileHandle(name: string, options: { create?: boolean } = {}): Promise<FileHandle> {
    const p = path.join(this._path, name);
    if (!fs.existsSync(p)) {
      if (!options.create) { throw new DOMException("not found", "NotFoundError"); }
      fs.mkdirSync(this._path, { recursive: true });
      fs.writeFileSync(p, "");
    }
    return new FileHandle(p, name);
  }
  async removeEntry(name: string, options: { recursive?: boolean } = {}): Promise<void> {
    fs.rmSync(path.join(this._path, name), { recursive: !!options.recursive, force: true });
  }
  async resolve(handle: HandleLike | null | undefined): Promise<string[] | null> {
    if (!handle || !handle._path) return null;
    const rel = path.relative(this._path, handle._path);
    if (rel.startsWith("..")) return null;
    return rel === "" ? [] : rel.split(path.sep);
  }
  async *entries(): AsyncGenerator<[string, DirHandle | FileHandle]> {
    for (const name of fs.readdirSync(this._path)) {
      const p = path.join(this._path, name);
      yield [name, fs.statSync(p).isDirectory() ? new DirHandle(p, name) : new FileHandle(p, name)];
    }
  }
  async *keys(): AsyncGenerator<string> { for await (const [k] of this.entries()) yield k; }
  async *values(): AsyncGenerator<DirHandle | FileHandle> { for await (const [, v] of this.entries()) yield v; }
  [Symbol.asyncIterator](): AsyncGenerator<[string, DirHandle | FileHandle]> { return this.entries(); }
  async isSameEntry(other: HandleLike | null | undefined): Promise<boolean> {
    return (other && other._path === this._path) as boolean; // cast keeps the falsy return
  }
  async queryPermission(): Promise<PermissionState> { return "granted"; }
  async requestPermission(): Promise<PermissionState> { return "granted"; }
}

// ---------- Web Locks over fs (shared across threads/processes) ----------
const LOCKS_DIR = path.join(OPFS_ROOT, ".web-locks");
function lockDirFor(name: string): string {
  return path.join(LOCKS_DIR, createHash("sha256").update(name).digest("hex").slice(0, 32));
}
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
interface LockOwner { pid: number; token?: string; name?: string; procStart?: string | null; }
async function tryAcquire(name: string): Promise<(() => void) | null> {
  fs.mkdirSync(LOCKS_DIR, { recursive: true });
  const dir = lockDirFor(name);
  try {
    fs.mkdirSync(dir);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    // Stale check: owner pid dead, or pid reused by a different process
    // (container restart: pids collide across instances, so also compare
    // /proc starttime). Locks left by a previous container instance must
    // not block unlock forever (observed in production use).
    try {
      const owner: LockOwner = JSON.parse(fs.readFileSync(path.join(dir, "owner.json"), "utf8"));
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
  let procStart: string | null = null;
  try {
    const stat = fs.readFileSync(`/proc/${process.pid}/stat`, "utf8");
    procStart = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
  } catch {}
  fs.writeFileSync(path.join(dir, "owner.json"),
    JSON.stringify({ pid: process.pid, token, name, procStart }));
  return () => {
    try {
      const owner: LockOwner = JSON.parse(fs.readFileSync(path.join(dir, "owner.json"), "utf8"));
      if (owner.token === token) fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  };
}
export interface LockShim { name: string; mode: string; }
export interface LockRequestOptions { mode?: string; ifAvailable?: boolean; signal?: AbortSignal; }
export type LockCallback<T> = (lock: LockShim | null) => Promise<T> | T;
export interface LocksShim {
  request<T>(name: string, optionsOrCb: LockRequestOptions | LockCallback<T>, maybeCb?: LockCallback<T>): Promise<T>;
  query(): Promise<{ held: unknown[]; pending: unknown[] }>;
}
const locksShim: LocksShim = {
  async request<T>(name: string, optionsOrCb: LockRequestOptions | LockCallback<T>, maybeCb?: LockCallback<T>): Promise<T> {
    let options: LockRequestOptions = {};
    let cb = optionsOrCb as LockCallback<T>;
    if (typeof optionsOrCb === "object") { options = optionsOrCb; cb = maybeCb as LockCallback<T>; }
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
  async query(): Promise<{ held: unknown[]; pending: unknown[] }> { return { held: [], pending: [] }; },
};

// ---------- fetch / XHR ----------
const realFetch: typeof fetch = globalThis.fetch.bind(globalThis);
function wrapFetch(): void {
  globalThis.fetch = async (url, opts = {}) => {
    // `url` may be a string, URL, or Request; only Request carries .url/.method.
    const req = url as Partial<Request>;
    const u = String(url && req.url ? req.url : url);
    const method = (opts && opts.method) || (url && req.method) || "GET";
    let hostPath = u;
    try { const parsed = new URL(u); hostPath = parsed.host + parsed.pathname; } catch {}
    if (u.includes(".wasm")) {
      const base = path.basename(new URL(u, "https://cloud.nordlocker.com").pathname);
      const local = path.join(WEB_DIR, "assets", base);
      dbg("[fetch] wasm local", base);
      const data = fs.readFileSync(local);
      return new Response(data, { status: 200, headers: { "Content-Type": "application/wasm" } });
    }
    const body = opts?.body as { byteLength?: number; length?: number } | null | undefined;
    const bodyBytes = opts && opts.body != null
      ? (typeof opts.body === "string" ? opts.body.length
        : body?.byteLength ?? body?.length ?? "?") : 0;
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
      dbg("[fetch] error", hostPath.slice(0, 100), String(e && (e as Error).message).slice(0, 200));
      throw e;
    }
  };
}

function hostPathOf(u: unknown): string {
  try { const p = new URL(String(u)); return p.host + p.pathname; }
  catch { return String(u).split("?")[0].slice(0, 140); }
}

export interface XhrEvent {
  type: string; target: unknown; currentTarget: unknown;
  [key: string]: unknown;
}
export type XhrEventHandler = (event: XhrEvent) => void;
export interface XhrUploadShim {
  onprogress: XhrEventHandler | null; onload: XhrEventHandler | null;
  onerror: XhrEventHandler | null; onloadstart: XhrEventHandler | null;
  onloadend: XhrEventHandler | null;
  addEventListener(type: string, fn: XhrEventHandler): void;
  removeEventListener(type: string, fn: XhrEventHandler): void;
  [key: string]: unknown; // the glue may set further on* handlers dynamically
}

class XMLHttpRequestShim {
  headers: Record<string, string>;
  private _listeners: Record<string, XhrEventHandler[]>;
  upload: XhrUploadShim;
  readyState: number; status: number; statusText: string;
  responseText: string; response: unknown; responseType: string;
  withCredentials: boolean; timeout: number;
  // Set by the glue / by open() and send(); `declare` keeps them absent
  // (undefined) until then, exactly as in the untyped version.
  declare onreadystatechange: XhrEventHandler | null;
  declare onload: XhrEventHandler | null;
  declare onerror: XhrEventHandler | null;
  declare onloadstart: XhrEventHandler | null;
  declare onloadend: XhrEventHandler | null;
  declare onprogress: XhrEventHandler | null;
  declare onabort: XhrEventHandler | null;
  declare ontimeout: XhrEventHandler | null;
  private declare _method: string;
  private declare _url: string;
  private declare _async: boolean;
  private declare _abort: AbortController | undefined;
  private declare _respHeaders: string | undefined;
  private declare _respHeaderMap: Map<string, string> | undefined;
  private declare _t0: number;
  constructor() {
    this.headers = {};
    this._listeners = {};
    const self = this;
    this.upload = {
      onprogress: null, onload: null, onerror: null, onloadstart: null, onloadend: null,
      addEventListener(type: string, fn: XhrEventHandler): void { (self._listeners["upload:" + type] ||= []).push(fn); },
      removeEventListener(type: string, fn: XhrEventHandler): void {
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
  addEventListener(type: string, fn: XhrEventHandler): void { (this._listeners[type] ||= []).push(fn); }
  removeEventListener(type: string, fn: XhrEventHandler): void {
    this._listeners[type] = (this._listeners[type] || []).filter((f) => f !== fn);
  }
  private _fire(type: string, ev: Record<string, unknown> = {}): void {
    const event: XhrEvent = { type, target: this, currentTarget: this, ...ev };
    try { // dynamic on* lookup, invoked as a method so `this` stays the XHR
      (this as unknown as Record<string, XhrEventHandler | undefined>)["on" + type]?.(event);
    } catch (e) { dbg("[xhr] handler error", type, String(e && (e as Error).message).slice(0, 200)); }
    for (const fn of [...(this._listeners[type] || [])]) {
      try { fn(event); } catch (e) { dbg("[xhr] listener error", type, String(e && (e as Error).message).slice(0, 200)); }
    }
  }
  private _fireUpload(type: string, ev: Record<string, unknown> = {}): void {
    const event: XhrEvent = { type, target: this.upload, currentTarget: this.upload, ...ev };
    try { (this.upload["on" + type] as XhrEventHandler | undefined)?.call(this.upload, event); } catch {}
    for (const fn of [...(this._listeners["upload:" + type] || [])]) {
      try { fn(event); } catch {}
    }
  }
  open(method: string, url: string, async = true): void {
    this._method = method; this._url = url; this._async = async; this.readyState = 1;
    this._fire("readystatechange");
  }
  setRequestHeader(k: string, v: string): void { this.headers[k] = v; }
  overrideMimeType(): void {}
  getAllResponseHeaders(): string { return this._respHeaders || ""; }
  getResponseHeader(k: string): string | null { return this._respHeaderMap?.get(k.toLowerCase()) ?? null; }
  abort(): void { this._abort?.abort(); this._fire("abort"); this._fire("loadend"); }
  send(body?: unknown): void {
    this._abort = new AbortController();
    const opts: RequestInit = { method: this._method, headers: this.headers, signal: this._abort.signal };
    if (body != null && this._method !== "GET" && this._method !== "HEAD") opts.body = body as BodyInit;
    const bodyLike = body as { byteLength?: number; length?: number; size?: number } | null | undefined;
    const bodyBytes = body != null
      ? (typeof body === "string" ? body.length : bodyLike?.byteLength ?? bodyLike?.length ?? bodyLike?.size ?? "?") : 0;
    this._t0 = Date.now();
    dbg("[xhr]", new Date().toISOString(), this._method, hostPathOf(this._url), "bodyBytes:", bodyBytes,
      "responseType:", this.responseType || "(text)");
    this._fire("loadstart");
    this._fireUpload("loadstart", { loaded: 0, total: typeof bodyBytes === "number" ? bodyBytes : 0, lengthComputable: true });
    realFetch(this._url, opts).then(async (res) => {
      this.status = res.status;
      this.statusText = res.statusText || "";
      this._respHeaderMap = new Map();
      const lines: string[] = [];
      res.headers.forEach((v, k) => { lines.push(`${k}: ${v}`); this._respHeaderMap?.set(k.toLowerCase(), v); });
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
      const respByteLength = (this.response && (this.response as { byteLength?: number }).byteLength) as number | null | undefined;
      const respBytes = respByteLength != null ? respByteLength : (this.responseText || "").length;
      this._fire("progress", { loaded: respBytes, total: respBytes, lengthComputable: true });
      this.readyState = 4;
      dbg("[xhr] ->", this.status, hostPathOf(this._url), "respBytes:", respBytes);
      recordNet({ kind: "xhr", method: this._method, hostPath: hostPathOf(this._url),
        bodyBytes: typeof bodyBytes === "number" ? bodyBytes : null,
        respBytes, status: this.status, ms: Date.now() - this._t0 });
      this._fire("readystatechange");
      this._fire("load");
      this._fire("loadend");
    }).catch((e: unknown) => {
      this.readyState = 4;
      dbg("[xhr] error", hostPathOf(this._url), String(e && (e as Error).message).slice(0, 200));
      this._fire("readystatechange");
      this._fire(e && (e as Error).name === "AbortError" ? "abort" : "error", { error: e });
      this._fire("loadend");
    });
  }
}

// ---------- storage ----------
export interface MemStorage {
  getItem(k: string): string | null;
  setItem(k: string, v: string): void;
  removeItem(k: string): void;
  clear(): void;
  key(i: number): string | null;
  readonly length: number;
}
function memStorage(): MemStorage {
  const m = new Map<string, string>();
  return {
    getItem: (k) => (m.has(k) ? (m.get(k) as string) : null),
    setItem: (k, v) => m.set(k, String(v)),
    removeItem: (k) => m.delete(k),
    clear: () => m.clear(),
    key: (i) => [...m.keys()][i] ?? null,
    get length() { return m.size; },
  };
}

// ---------- installed shim shapes ----------
interface StorageManagerShim {
  getDirectory(): Promise<DirHandle>;
  estimate(): Promise<{ usage: number; quota: number }>;
  persist(): Promise<boolean>;
  persisted(): Promise<boolean>;
}
interface NavigatorShim {
  userAgent: string; appVersion: string; platform: string;
  language: string; languages: string[]; hardwareConcurrency: number;
  onLine: boolean; storage: StorageManagerShim; locks: LocksShim;
  clipboard: { writeText(): Promise<void>; readText(): Promise<string> };
  permissions: { query(): Promise<{ state: PermissionState; addEventListener(): void }> };
  userAgentData: { brands: Array<{ brand: string; version: string }>; mobile: boolean; platform: string };
}
// Callable proxy element: any property access or call yields another one.
interface ElementShim {
  (...args: unknown[]): ElementShim;
  style: Record<string, unknown>;
  classList: { add(): void; remove(): void; toggle(): void; contains(): boolean };
  length: number;
  [key: string]: unknown;
}
interface DocumentShim {
  createElement(): ElementShim; createElementNS(): ElementShim;
  createDocumentFragment(): ElementShim; createTextNode(): ElementShim;
  documentElement: ElementShim; head: ElementShim; body: ElementShim;
  querySelectorAll(): ElementShim[]; querySelector(): ElementShim | null;
  getElementsByTagName(): ElementShim[]; getElementById(): ElementShim | null;
  addEventListener(): void; removeEventListener(): void;
  cookie: string; title: string; visibilityState: string; hidden: boolean;
  fonts: { add(): void; delete(): void; check(): boolean; load(): Promise<unknown[]> };
}
interface MediaQueryListShim {
  matches: boolean; media: string;
  addEventListener(): void; removeEventListener(): void;
  addListener(): void; removeListener(): void;
}
interface ScreenShim { width: number; height: number; availWidth: number; availHeight: number; }
interface HistoryShim {
  pushState(): void; replaceState(): void; back(): void; forward(): void; state: null;
}
interface CustomElementsShim {
  define(): void; get(): undefined; whenDefined(): Promise<void>; upgrade(): void;
}

export interface InstallBrowserEnvOptions { worker?: boolean; }

export function installBrowserEnv({ worker = false }: InstallBrowserEnvOptions = {}): void {
  fs.mkdirSync(OPFS_ROOT, { recursive: true, mode: 0o700 });
  const storage: StorageManagerShim = {
    getDirectory: async () => new DirHandle(OPFS_ROOT, ""),
    estimate: async () => ({ usage: 0, quota: 1 << 30 }),
    persist: async () => true,
    persisted: async () => true,
  };
  const nav: NavigatorShim = {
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
    permissions: { query: async () => ({ state: "granted" as PermissionState, addEventListener() {} }) },
    userAgentData: { brands: [{ brand: "Chromium", version: "143" }], mobile: false, platform: "Linux" },
  };
  try { Object.defineProperty(globalThis, "navigator", { value: nav, configurable: true }); }
  catch { g.navigator = nav; }

  g.self = globalThis;
  g.XMLHttpRequest = XMLHttpRequestShim;
  wrapFetch();

  if (worker) {
    g.name = "em-pthread";
    const WorkerGlobalScope = class WorkerGlobalScope {};
    g.WorkerGlobalScope = WorkerGlobalScope;
    g.DedicatedWorkerGlobalScope = class DedicatedWorkerGlobalScope extends WorkerGlobalScope {};
    g.location = new URL("https://cloud.nordlocker.com/assets/nlcore.5.11.9-D2eH713qApZ8SffCVrT_.js");
    g.importScripts = () => { throw new Error("importScripts unsupported"); };
    return;
  }

  g.name = "";
  g.window = globalThis;
  g.location = new URL("https://cloud.nordlocker.com/");
  const el = (): ElementShim => new Proxy(function () {}, {
    get: (_t, p) => {
      if (p === "style") return {};
      if (p === Symbol.toPrimitive) return () => "";
      if (p === "length") return 0;
      if (p === "classList") return { add() {}, remove() {}, toggle() {}, contains: () => false };
      return el();
    },
    apply: () => el(),
  }) as unknown as ElementShim;
  const documentShim: DocumentShim = {
    createElement: () => el(), createElementNS: () => el(),
    createDocumentFragment: () => el(), createTextNode: () => el(),
    documentElement: el(), head: el(), body: el(),
    querySelectorAll: () => [], querySelector: () => null,
    getElementsByTagName: () => [], getElementById: () => null,
    addEventListener() {}, removeEventListener() {},
    cookie: "", title: "", visibilityState: "visible", hidden: false,
    fonts: { add() {}, delete() {}, check: () => true, load: async () => [] },
  };
  g.document = documentShim;
  g.localStorage = memStorage();
  g.sessionStorage = memStorage();
  g.matchMedia = (): MediaQueryListShim => ({ matches: false, media: "", addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
  const ObserverShim = class { observe(): void {} unobserve(): void {} disconnect(): void {} };
  g.ResizeObserver = ObserverShim;
  g.IntersectionObserver = ObserverShim;
  g.MutationObserver = ObserverShim;
  g.requestAnimationFrame = (cb: (time: number) => void) => setTimeout(() => cb(Date.now()), 0);
  g.cancelAnimationFrame = clearTimeout;
  g.requestIdleCallback = (cb: (deadline: { didTimeout: boolean; timeRemaining: () => number }) => void) =>
    setTimeout(() => cb({ didTimeout: false, timeRemaining: () => 50 }), 0);
  g.cancelIdleCallback = clearTimeout;
  g.getComputedStyle = () => ({ getPropertyValue: () => "" });
  const customElements: CustomElementsShim = { define() {}, get: () => undefined, whenDefined: async () => {}, upgrade() {} };
  g.customElements = customElements;
  g.innerWidth = 1280; g.innerHeight = 800; g.devicePixelRatio = 1;
  const screen: ScreenShim = { width: 1280, height: 800, availWidth: 1280, availHeight: 800 };
  g.screen = screen;
  const history: HistoryShim = { pushState() {}, replaceState() {}, back() {}, forward() {}, state: null };
  g.history = history;
  g.addEventListener = () => {};
  g.removeEventListener = () => {};
  g.dispatchEvent = () => true;
  g.scrollTo = () => {};
  g.alert = () => {};
  for (const n of ["HTMLElement", "Element", "Node", "Event", "CustomEvent", "MouseEvent",
    "KeyboardEvent", "FocusEvent", "SVGElement", "HTMLInputElement", "HTMLAnchorElement",
    "HTMLCanvasElement", "DocumentFragment", "Text", "Comment", "DOMParser", "XMLSerializer",
    "FileReader", "Image", "Audio", "OffscreenCanvas", "Notification", "SharedWorker"]) {
    if (!(n in globalThis)) { try { g[n] = class {}; } catch {} }
  }
  if (!g.Event) g.Event = class Event { type: string; constructor(type: string) { this.type = type; } };
}
