#!/usr/bin/env node
// Docker HEALTHCHECK: bridge answers /__health with the bridge token.
// Fails (unhealthy) before login / while the bridge is wedged, which is
// the honest signal on Unraid's Docker tab.
import * as fs from "node:fs";
import * as path from "node:path";

const configDir: string = process.env.NL_CONFIG_DIR || "/config";
const port: number = Number(process.env.NL_BRIDGE_PORT || 8787);
let token: string = process.env.BRIDGE_TOKEN || "";
if (!token) {
  try {
    token = fs.readFileSync(path.join(configDir, "bridge-token.txt"), "utf8")
      .trim();
  } catch {}
}
try {
  const res = await fetch(`http://127.0.0.1:${port}/__health`, {
    headers: { Authorization: "Basic " +
      Buffer.from(`bridge:${token}`).toString("base64") },
    signal: AbortSignal.timeout(8000),
  });
  process.exit(res.status === 200 ? 0 : 1);
} catch {
  process.exit(1);
}
