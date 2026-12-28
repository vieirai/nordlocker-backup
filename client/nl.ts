#!/usr/bin/env node
// NordLocker headless CLI (pinned NLCore 6.2.1 / web 5.11.9).
// Copy-not-sync; there is deliberately NO delete command.
// Usage:
//   nl login-status
//   nl quota
//   nl list [remotePath]
//   nl mkdir <remotePath>
//   nl upload <localFile> <remotePath>
//   nl download <remotePath> <localFile>
//   nl rename <remotePath> <newName>
// Progress -> stderr. Exit codes: 0 ok, 2 usage, 3 auth/MFA, 4 not found,
// 5 conflict, 6 canary/version, 7 core/network, 8 quota.
import { NLClient, NLError, verifyPinnedAssets } from "./lib/nlclient.js";

const [cmd, ...args] = process.argv.slice(2);
const err = (...a: unknown[]): void => console.error(...a);
function usage(): never {
  err("usage: nl <login-status|quota|list|mkdir|upload|download|rename> [args]");
  process.exit(2);
}
if (!cmd) usage();

const fmtBytes = (n: number | null | undefined): string => n == null ? "?" :
  n >= 1e9 ? (n / 1e9).toFixed(2) + " GB" :
  n >= 1e6 ? (n / 1e6).toFixed(2) + " MB" :
  n >= 1e3 ? (n / 1e3).toFixed(1) + " kB" : n + " B";
function progressPrinter(label: string): (p: number) => void {
  let last = -1;
  return (p: number): void => {
    const pct = Math.floor(p * 100);
    if (pct !== last) { last = pct; err(`\r${label} ${pct}%`); }
  };
}

try {
  if (cmd === "canary") {
    const n = verifyPinnedAssets();
    console.log(`canary ok: ${n} pinned assets match manifest`);
    process.exit(0);
  }
  const client = await NLClient.open({ log: process.env.NL_DEBUG ? err : () => {} });
  switch (cmd) {
    case "login-status": {
      console.log(JSON.stringify(client.loginStatus(), null, 2));
      break;
    }
    case "quota": {
      const q = await client.quota();
      console.log(`used ${q.used} (${fmtBytes(q.used)})  available ${q.available} (${fmtBytes(q.available)})`);
      break;
    }
    case "list": {
      const nodes = await client.list(args[0] || "/");
      for (const n of nodes) {
        console.log(`${n.isDir ? "DIR " : "FILE"} ${String(n.size ?? "").padStart(12)}  ${n.name}`);
      }
      err(`${nodes.length} node(s)`);
      break;
    }
    case "mkdir": {
      if (!args[0]) usage();
      const n = await client.mkdir(args[0]);
      console.log(`mkdir ok: ${args[0]} (${n.nodeIdStr})`);
      break;
    }
    case "upload": {
      if (!args[0] || !args[1]) usage();
      const { node, stats } = await client.uploadFile(args[0], args[1],
        { onProgress: progressPrinter("upload") });
      err("");
      console.log(`upload ok: ${args[1]} size=${node?.size} elapsedMs=${stats.elapsedMs}`);
      break;
    }
    case "download": {
      if (!args[0] || !args[1]) usage();
      const { bytes, stats } = await client.downloadFile(args[0], args[1],
        { onProgress: progressPrinter("download") });
      err("");
      console.log(`download ok: ${args[1]} bytes=${bytes} elapsedMs=${stats.elapsedMs}`);
      break;
    }
    case "rename": {
      if (!args[0] || !args[1]) usage();
      const n = await client.rename(args[0], args[1]);
      console.log(`rename ok: ${args[0]} -> ${n?.name}`);
      break;
    }
    default: usage();
  }
  process.exit(0);
} catch (e) {
  if (e instanceof NLError) { err("error:", e.message); process.exit(e.exitCode); }
  const errObj = e as { message?: unknown } | null;
  err("error:", String(errObj && errObj.message || e).slice(0, 500));
  process.exit(7);
}
