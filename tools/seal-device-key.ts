// Seal the raw device key to the identity public key in place.
// Keeps a mode-600 rollback copy (device-key.json.raw.bak) and verifies
// unseal round-trip before writing. Prints no secret material.
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createHash } from "node:crypto";
import { sealDeviceKey, unsealDeviceKey } from "../client/lib/nlclient.js";
import type { DeviceKeyFile, IdentityFile } from "../client/lib/nlclient.js";

const configDir = process.env.NL_CONFIG_DIR ||
  path.join(os.homedir(), ".config", "nordlocker-backup");
const identityFile = process.env.NL_IDENTITY_FILE || path.join(configDir, "identity.json");
const deviceKeyFile = process.env.NL_DEVICE_KEY_FILE || path.join(configDir, "device-key.json");

const ident = JSON.parse(fs.readFileSync(identityFile, "utf8")) as IdentityFile;
const stored = JSON.parse(fs.readFileSync(deviceKeyFile, "utf8")) as DeviceKeyFile;
if (stored.sealed_device_key && !stored.device_key_b64) {
  console.log("already sealed; nothing to do");
  process.exit(0);
}
if (!stored.device_key_b64) { console.error("no raw device key found"); process.exit(1); }
if (!ident.public_key_b64 || !ident.private_key_b64) {
  console.error("identity key material missing"); process.exit(1);
}
const deviceKey = Buffer.from(stored.device_key_b64, "base64");
const sealed = sealDeviceKey(deviceKey, Buffer.from(ident.public_key_b64, "base64"));
const roundTrip = unsealDeviceKey(sealed,
  Buffer.from(ident.private_key_b64, "base64"),
  Buffer.from(ident.public_key_b64, "base64"));
const h = (b: Uint8Array): string =>
  createHash("sha256").update(b).digest("hex");
if (h(roundTrip) !== h(deviceKey)) {
  console.error("round-trip verification FAILED; not writing");
  process.exit(1);
}
const backup = deviceKeyFile + ".raw.bak";
fs.copyFileSync(deviceKeyFile, backup);
fs.chmodSync(backup, 0o600);
const tmp = deviceKeyFile + ".tmp";
fs.writeFileSync(tmp, JSON.stringify({ sealed_device_key: sealed }), { mode: 0o600 });
fs.renameSync(tmp, deviceKeyFile);
fs.chmodSync(deviceKeyFile, 0o600);
console.log(`sealed ${deviceKey.length}-byte device key; rollback at ${backup} (mode 600)`);
