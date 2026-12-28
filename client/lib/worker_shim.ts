// Worker shim: maps browser Worker(url,{type:'module',name:'em-pthread'})
// onto node:worker_threads, prepending the browser-env prelude.
//
// Like browser_env.ts this is the untyped Nord/browser boundary: messages
// to/from the NLCore glue are `unknown` here and only the Worker-shaped
// surface we install is modelled.
import { Worker as NodeWorker, type Transferable } from "node:worker_threads";
import * as fs from "node:fs";
import * as path from "node:path";
import { WEB_DIR, dbg } from "./browser_env.js";
import * as os from "node:os";
import { fileURLToPath } from "node:url";

const CORE_DIR = path.dirname(fileURLToPath(import.meta.url));
// Worker entry files embed the (proprietary, fetched-at-runtime) NLCore glue
// text, so they are written to a private temp dir, never into /config or the
// image layers, and removed when the worker terminates.
const WORKER_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "nordlocker-workers-"));
try { fs.chmodSync(WORKER_DIR, 0o700); } catch {}

const blobs = new Map<string, Blob>();
let blobSeq = 0;
URL.createObjectURL = (blob: Blob | MediaSource): string => {
  const id = "blob:shim-" + (++blobSeq); blobs.set(id, blob as Blob); return id;
};
URL.revokeObjectURL = (): void => {};

function prelude(): string {
  // Compiled output: dist/client/lib/worker_shim.js, with browser_env.js
  // compiled alongside it.
  const envPath = path.join(CORE_DIR, "browser_env.js");
  return [
    `import { parentPort } from "node:worker_threads";`,
    `import { installBrowserEnv } from ${JSON.stringify(envPath)};`,
    `installBrowserEnv({ worker: true });`,
    `let _onmessage = null;`,
    `const _msgListeners = new Set();`,
    `Object.defineProperty(globalThis, "onmessage", {`,
    `  get: () => _onmessage,`,
    `  set: (fn) => { _onmessage = fn; },`,
    `  configurable: true,`,
    `});`,
    `globalThis.postMessage = (msg, transfer) => parentPort.postMessage(msg, transfer);`,
    `globalThis.addEventListener = (type, fn) => { if (type === "message") _msgListeners.add(fn); };`,
    `globalThis.removeEventListener = (type, fn) => { if (type === "message") _msgListeners.delete(fn); };`,
    `globalThis.dispatchEvent = () => true;`,
    `globalThis.close = () => process.exit(0);`,
    `parentPort.on("message", (data) => {`,
    `  try { if (_onmessage) _onmessage({ data }); }`,
    `  catch (e) { console.error("[worker-handler-error]", String(e && e.stack || e).slice(0, 500)); }`,
    `  for (const fn of [..._msgListeners]) { try { fn({ data }); } catch (e) { console.error("[worker-listener-error]", String(e && e.stack || e).slice(0, 500)); } }`,
    `});`,
    ``,
  ].join("\n");
}

export interface WorkerMessageEvent { data: unknown; }
export type WorkerMessageHandler = (event: WorkerMessageEvent) => void;
export type WorkerErrorHandler = (err: Error) => void;
export type WorkerEventHandler = WorkerMessageHandler | WorkerErrorHandler;
export interface WorkerShimOptions {
  name?: string;
  // Accepted (the glue passes {type:'module'}) but not otherwise used:
  // the generated worker file is always an ES module (.mjs).
  type?: string;
}
interface WorkerListeners {
  message: WorkerMessageHandler[];
  error: WorkerErrorHandler[];
  messageerror: WorkerErrorHandler[];
  [key: string]: WorkerEventHandler[]; // the glue may register other types
}
// Debug-only peek at the glue's message shape; never assumed present.
function cmdOf(msg: unknown): unknown { return msg && (msg as { cmd?: unknown }).cmd; }

export class WorkerShim {
  onmessage: WorkerMessageHandler | null;
  onerror: WorkerErrorHandler | null;
  private _listeners: WorkerListeners;
  // Assigned in the constructor before _ready starts; `!` because the
  // async spawn closure reads it and TS cannot order the two.
  private _queue!: Array<[unknown, readonly Transferable[] | undefined]>;
  private _ready: Promise<void>;
  // Assigned once the worker spawns; `declare` keeps them absent
  // (undefined) until then, exactly as in the untyped version.
  private declare _w: NodeWorker | undefined;
  private declare _file: string | undefined;
  constructor(url: string | URL, opts: WorkerShimOptions = {}) {
    this._listeners = { message: [], error: [], messageerror: [] };
    this.onmessage = null;
    this.onerror = null;
    this._queue = [];
    this._ready = (async (): Promise<void> => {
      let text: string;
      const blob = blobs.get(String(url));
      if (blob) {
        text = await blob.text();
      } else {
        const base = path.basename(new URL(String(url), "https://cloud.nordlocker.com").pathname);
        text = fs.readFileSync(path.join(WEB_DIR, "assets", base), "utf8");
      }
      // .mjs: the temp file lives outside any package, so the extension is
      // what makes Node load the prelude+glue as an ES module.
      const file = path.join(WORKER_DIR, "worker-" + Math.random().toString(36).slice(2) + ".mjs");
      fs.writeFileSync(file, prelude() + text, { mode: 0o600 });
      this._file = file;
      dbg("[worker-shim] spawning", opts.name || "", file);
      const w = new NodeWorker(file, { name: opts.name || "worker" });
      this._w = w;
      w.on("message", (data: unknown) => {
        dbg("[from-worker] cmd", cmdOf(data));
        for (const fn of [...this._listeners.message]) { try { fn({ data }); } catch (e) { console.error(e); } }
        if (this.onmessage) { try { this.onmessage({ data }); } catch (e) { console.error("[main onmessage error]", String((e && (e as Error).stack) || e).slice(0, 500)); } }
      });
      w.on("error", (err: Error) => {
        console.error("[worker-error]", String((err && err.stack) || err).slice(0, 600));
        for (const fn of this._listeners.error) fn(err);
        if (this.onerror) this.onerror(err);
      });
      w.on("exit", (code: number) => dbg("[worker-exit]", code));
      for (const [msg, transfer] of this._queue) w.postMessage(msg, transfer);
      this._queue = [];
    })();
    this._ready.catch((e: unknown) => console.error("[worker-shim init error]", String((e && (e as Error).stack) || e).slice(0, 600)));
  }
  postMessage(msg: unknown, transfer?: readonly Transferable[]): void {
    dbg("[to-worker] cmd", cmdOf(msg));
    if (this._w) this._w.postMessage(msg, transfer);
    else this._queue.push([msg, transfer]);
  }
  addEventListener(type: string, fn: WorkerEventHandler): void { (this._listeners[type] ||= []).push(fn); }
  removeEventListener(type: string, fn: WorkerEventHandler): void {
    this._listeners[type] = (this._listeners[type] || []).filter((f) => f !== fn);
  }
  terminate(): Promise<number> | undefined {
    if (this._file) { try { fs.rmSync(this._file, { force: true }); } catch {} }
    if (this._w) return this._w.terminate();
    return undefined;
  }
}

export function installWorkerShim(): void {
  // Same typed globals helper as browser_env.ts: WorkerShim is not the
  // DOM Worker constructor type and does not claim to be.
  const g = globalThis as Record<string, unknown>;
  g.Worker = WorkerShim;
}
