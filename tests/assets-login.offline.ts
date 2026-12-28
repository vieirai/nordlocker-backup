// Offline tests: pinned-asset fetch (mocked network, fail-closed) and the
// identity-unlock helper (synthetic libsodium-encrypted identity).
// No live NordLocker calls, no real secrets.
import { test } from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { ensureAssets, readManifest } from "../src/fetch-assets.js";

interface FakeManifestDir {
  dir: string;
  manifest: string;
}

interface SyntheticIdentityFixture {
  salt_b64: string;
  encrypted_private_key_b64: string;
  public_key_b64: string;
  plain_b64: string;
}

const sha256 = (buf: Buffer): string =>
  createHash("sha256").update(buf).digest("hex");

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null &&
    !Array.isArray(value);
}

function isSyntheticIdentityFixture(
  value: unknown,
): value is SyntheticIdentityFixture {
  return isRecord(value) &&
    typeof value.salt_b64 === "string" &&
    typeof value.encrypted_private_key_b64 === "string" &&
    typeof value.public_key_b64 === "string" &&
    typeof value.plain_b64 === "string";
}

function privateKeyB64FromJson(text: string): unknown {
  const parsed: unknown = JSON.parse(text);
  return isRecord(parsed) ? parsed.private_key_b64 : undefined;
}

function fakeManifestDir(files: Record<string, Buffer>): FakeManifestDir {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nlb-test-"));
  const manifest = path.join(dir, "MANIFEST.sha256");
  fs.writeFileSync(manifest, Object.entries(files)
    .map(([name, data]) => `${sha256(data)}  assets/${name}`).join("\n") + "\n");
  return { dir, manifest };
}

test("asset fetch downloads, verifies, and is idempotent", async () => {
  const files: Record<string, Buffer<ArrayBuffer>> = {
    "a.js": Buffer.from("alpha"), "b.wasm": Buffer.from("beta"),
  };
  const { dir, manifest } = fakeManifestDir(files);
  const webDir = path.join(dir, "web");
  let fetches = 0;
  const fetchImpl = async (url: string): Promise<Response> => {
    fetches++;
    const name = url.split("/").at(-1) ?? "";
    return new Response(files[name], { status: 200 });
  };
  const first = await ensureAssets(
    { webDir, baseUrl: "https://example.invalid/assets",
      manifestPath: manifest, fetchImpl });
  assert.equal(first.downloaded.length, 2);
  assert.equal(fs.readFileSync(path.join(webDir, "assets/a.js"), "utf8"),
    "alpha");
  assert.ok(fs.existsSync(path.join(webDir, "MANIFEST.sha256")));
  const second = await ensureAssets(
    { webDir, baseUrl: "https://example.invalid/assets",
      manifestPath: manifest, fetchImpl });
  assert.equal(second.downloaded.length, 0);
  assert.equal(second.present.length, 2);
  assert.equal(fetches, 2);
});

test("asset fetch fails closed on hash mismatch and HTTP error", async () => {
  const files: Record<string, Buffer<ArrayBuffer>> = { "a.js": Buffer.from("alpha") };
  const { dir, manifest } = fakeManifestDir(files);
  await assert.rejects(
    ensureAssets({ webDir: path.join(dir, "web1"),
      baseUrl: "https://example.invalid/assets", manifestPath: manifest,
      fetchImpl: async () => new Response("tampered", { status: 200 }) }),
    /hash mismatch/);
  assert.ok(!fs.existsSync(path.join(dir, "web1", "assets/a.js")));
  await assert.rejects(
    ensureAssets({ webDir: path.join(dir, "web2"),
      baseUrl: "https://example.invalid/assets", manifestPath: manifest,
      fetchImpl: async () => new Response("nope", { status: 404 }) }),
    /rotated/);
});

test("shipped manifest lists the 14 pinned assets, no asset files in repo", () => {
  const entries = readManifest();
  assert.equal(entries.length, 14);
  for (const e of entries) {
    assert.match(e.relPath, /^assets\/.+5\.11\.9.+\.(js|wasm)$/);
    assert.match(e.sha256, /^[0-9a-f]{64}$/);
  }
});

test("identity unlock helper round-trips a synthetic identity", () => {
  // Build a synthetic identity exactly as Nord does (Argon2id + XChaCha20-
  // Poly1305 via libsodium), then unlock it with the shipped helper.
  const setup = spawnSync("python3", ["-c", `
import base64, ctypes, json, os
sodium = ctypes.CDLL("libsodium.so.23")
sodium.sodium_init()
password = b"correct horse battery staple"
salt = os.urandom(16)
master = ctypes.create_string_buffer(32)
assert sodium.crypto_pwhash(master, 32, password, len(password), salt,
                            3, 268435456, 2) == 0
secret = os.urandom(32)
public = os.urandom(32)
plain = secret + public
nonce = os.urandom(24)
cipher = ctypes.create_string_buffer(len(plain) + 16)
cipher_len = ctypes.c_ulonglong(0)
assert sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    cipher, ctypes.byref(cipher_len), plain, len(plain),
    None, 0, None, nonce, master) == 0
blob = nonce + cipher.raw[:cipher_len.value]
print(json.dumps({
  "salt_b64": base64.b64encode(salt).decode(),
  "encrypted_private_key_b64": base64.b64encode(blob).decode(),
  "public_key_b64": base64.b64encode(public).decode(),
  "plain_b64": base64.b64encode(plain).decode(),
}))
`], { encoding: "utf8" });
  if (setup.status !== 0) {
    // libsodium unavailable in this environment; helper is exercised in
    // the container image instead. Report, don't silently pass.
    console.log("SKIP unlock helper test: libsodium unavailable:",
      setup.stderr.slice(0, 200));
    return;
  }
  const fixtureJson: unknown = JSON.parse(setup.stdout);
  if (!isSyntheticIdentityFixture(fixtureJson)) {
    throw new Error("synthetic identity setup returned unexpected JSON");
  }
  const fixture: SyntheticIdentityFixture = fixtureJson;
  // Compiled tests live in dist/tests/, two levels below the repo root.
  const helper = path.join(
    path.dirname(fileURLToPath(import.meta.url)), "..", "..", "tools",
    "unlock-identity.py");
  const ok = spawnSync("python3", [helper], {
    encoding: "utf8",
    input: JSON.stringify({ ...fixture,
      cloud_password: "correct horse battery staple" }),
  });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(privateKeyB64FromJson(ok.stdout), fixture.plain_b64);
  const bad = spawnSync("python3", [helper], {
    encoding: "utf8",
    input: JSON.stringify({ ...fixture, cloud_password: "wrong" }),
  });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /wrong Cloud password/);
});
