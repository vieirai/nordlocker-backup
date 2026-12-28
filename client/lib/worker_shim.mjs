// Worker shim: maps browser Worker(url,{type:'module',name:'em-pthread'})
// onto node:worker_threads, prepending the browser-env prelude.
import { Worker as NodeWorker } from "node:worker_threads";
import * as fs from "node:fs";
import * as path from "node:path";
import { WEB_DIR, dbg } from "./browser_env.mjs";
import * as os from "node:os";
import { fileURLToPath } from "node:url";

const CORE_DIR = path.dirname(fileURLToPath(import.meta.url));
// Worker entry files embed the (proprietary, fetched-at-runtime) NLCore glue
// text, so they are written to a private temp dir, never into /config or the
// image layers, and removed when the worker terminates.
const WORKER_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "nordlocker-workers-"));
try { fs.chmodSync(WORKER_DIR, 0o700); } catch {}

const blobs = new Map();
let blobSeq = 0;
URL.createObjectURL = (blob) => { const id = "blob:shim-" + (++blobSeq); blobs.set(id, blob); return id; };
URL.revokeObjectURL = () => {};

function prelude() {
  const envPath = path.join(CORE_DIR, "browser_env.mjs");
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

export class WorkerShim {
  constructor(url, opts = {}) {
    this._listeners = { message: [], error: [], messageerror: [] };
    this.onmessage = null;
    this.onerror = null;
    this._queue = [];
    this._ready = (async () => {
      let text;
      const blob = blobs.get(String(url));
      if (blob) {
        text = await blob.text();
      } else {
        const base = path.basename(new URL(String(url), "https://cloud.nordlocker.com").pathname);
        text = fs.readFileSync(path.join(WEB_DIR, "assets", base), "utf8");
      }
      const file = path.join(WORKER_DIR, "worker-" + Math.random().toString(36).slice(2) + ".mjs");
      fs.writeFileSync(file, prelude() + text, { mode: 0o600 });
      this._file = file;
      dbg("[worker-shim] spawning", opts.name || "", file);
      const w = new NodeWorker(file, { name: opts.name || "worker" });
      this._w = w;
      w.on("message", (data) => {
        dbg("[from-worker] cmd", data && data.cmd);
        for (const fn of [...this._listeners.message]) { try { fn({ data }); } catch (e) { console.error(e); } }
        if (this.onmessage) { try { this.onmessage({ data }); } catch (e) { console.error("[main onmessage error]", String(e && e.stack || e).slice(0, 500)); } }
      });
      w.on("error", (err) => {
        console.error("[worker-error]", String(err && err.stack || err).slice(0, 600));
        for (const fn of this._listeners.error) fn(err);
        if (this.onerror) this.onerror(err);
      });
      w.on("exit", (code) => dbg("[worker-exit]", code));
      for (const [msg, transfer] of this._queue) w.postMessage(msg, transfer);
      this._queue = [];
    })();
    this._ready.catch((e) => console.error("[worker-shim init error]", String(e && e.stack || e).slice(0, 600)));
  }
  postMessage(msg, transfer) {
    dbg("[to-worker] cmd", msg && msg.cmd);
    if (this._w) this._w.postMessage(msg, transfer);
    else this._queue.push([msg, transfer]);
  }
  addEventListener(type, fn) { (this._listeners[type] ||= []).push(fn); }
  removeEventListener(type, fn) { this._listeners[type] = (this._listeners[type] || []).filter((f) => f !== fn); }
  terminate() {
    if (this._file) { try { fs.rmSync(this._file, { force: true }); } catch {} }
    if (this._w) return this._w.terminate();
  }
}

export function installWorkerShim() {
  globalThis.Worker = WorkerShim;
}
