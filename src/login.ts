// Interactive login bootstrap: Nord Account login + MFA (TOTP) + Cloud
// password identity unlock + NLCore device registration.
//
//   docker compose stop            # main container must not be running
//   docker compose run --rm nordlocker-backup login
//
// Writes ONLY mode-600 state to /config: nordlocker-token.json,
// identity.json, device-key.json. Passwords/TOTP are prompted (hidden),
// used once in memory, and never stored or logged. Exactly one password
// attempt and one TOTP attempt per run: on failure, stop and think —
// repeated attempts risk account lockout.
//
// STATUS: the individual steps were each proven live during development
// (login+MFA, token exchange, identity unlock, device registration), but
// this combined interactive command has NOT yet been run end-to-end
// against a live account. Treat the first run as a test: keep the manual
// state-seeding fallback in README.md in mind, and do not delete any
// existing working state until `status`/`quota` verify the new one.
import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline";
import { spawn } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  CONFIG_PATHS, PINNED_WEB_VERSION, loadCore, renewToken, sealDeviceKey,
  unwrapCoreResult, throwOnCoreError, uuidObjToString, uuidToObj,
  writeJson600,
  type CoreRegisterDeviceValue, type CoreSessionParams,
  type CoreUnlockValue, type NordToken,
} from "../client/lib/nlclient.js";
import type { CredentialsConfig } from "./config.js";

export type LoginCredentials = CredentialsConfig;

export interface RunLoginOptions {
  log?: (message: string) => void;
  credentials?: LoginCredentials | null;
  replaceExisting?: boolean;
}

export interface RunLoginResult {
  expiresAt: string;
  renewExpiresAt: string | undefined;
}

export type LoginResult = RunLoginResult;

interface PromptOptions {
  hidden?: boolean;
}

type MutableReadlineInterface = readline.Interface & {
  _writeToOutput?: (chunk: string) => void;
};

interface SessionRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string | null;
}

interface SessionResponse {
  res: Response;
  url: string;
  text: string;
}

interface SessionJsonResponse {
  res: Response;
  data: unknown;
}

interface UnlockIdentityOptions {
  salt: string;
  encryptedPrivateKey: string;
  publicKey: string;
  cloudPassword: string;
}

interface IdentityKey {
  salt: string;
  encrypted_private_key: string;
  public_key: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null &&
    !Array.isArray(value);
}

function isNordToken(value: unknown): value is NordToken {
  return isRecord(value) &&
    typeof value.token === "string" &&
    typeof value.renew_token === "string" &&
    typeof value.expires_at === "string" &&
    (value.renew_expires_at === undefined ||
      typeof value.renew_expires_at === "string") &&
    (value.device_id === undefined || value.device_id === null ||
      typeof value.device_id === "string") &&
    (value.user_uuid === undefined ||
      typeof value.user_uuid === "string");
}

const API = "https://api.nordlocker.com";
const HEADERS: Record<string, string> = {
  "X-NordLocker-Client":
    `platform="web", version="${PINNED_WEB_VERSION}", os="Linux", browser="Chrome 143"`,
  "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 " +
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
  Origin: "https://cloud.nordlocker.com",
  Referer: "https://cloud.nordlocker.com/",
};
const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

// --- prompts (hidden for secrets) -------------------------------------------
function prompt(
  question: string,
  { hidden = false }: PromptOptions = {},
): Promise<string> {
  return new Promise((resolve, reject) => {
    const rl = readline.createInterface(
      { input: process.stdin, output: process.stderr, terminal: true },
    ) as MutableReadlineInterface;
    if (hidden) {
      // Mute echo after the question is written.
      const origWrite = rl._writeToOutput?.bind(rl);
      let muted = false;
      rl._writeToOutput = (s: string) => {
        if (!muted) process.stderr.write(s);
      };
      rl.question(question, (answer) => {
        muted = false;
        process.stderr.write("\n");
        rl.close();
        resolve(answer);
      });
      muted = true;
      void origWrite;
    } else {
      rl.question(question, (answer) => { rl.close(); resolve(answer.trim()); });
    }
    rl.on("SIGINT", () => { rl.close(); reject(new Error("interrupted")); });
  });
}

// --- tiny cookie jar + redirect-following fetch ------------------------------
class Session {
  private readonly cookies = new Map<string, string>();

  storeCookies(res: Response, url: string): void {
    const setCookies = res.headers.getSetCookie?.() || [];
    for (const line of setCookies) {
      const [pair] = line.split(";");
      const idx = pair.indexOf("=");
      if (idx > 0) {
        this.cookies.set(`${new URL(url).host}:${pair.slice(0, idx).trim()}`,
          pair.slice(idx + 1).trim());
      }
    }
  }
  cookieHeader(url: string): string {
    const host = new URL(url).host;
    const pairs: string[] = [];
    for (const [k, v] of this.cookies) {
      const [h, name] = [k.slice(0, k.indexOf(":")), k.slice(k.indexOf(":") + 1)];
      // Host-only-ish matching, plus parent-domain cookies for nordaccount.
      if (host === h || host.endsWith("." + h.replace(/^\./, "")) ||
          h.endsWith("." + host)) pairs.push(`${name}=${v}`);
    }
    return pairs.join("; ");
  }
  async request(
    url: string,
    { method = "GET", headers = {}, body = null }: SessionRequestOptions = {},
  ): Promise<SessionResponse> {
    let current = url, curMethod = method, curBody = body;
    for (let hop = 0; hop < 15; hop++) {
      const cookie = this.cookieHeader(current);
      const res = await fetch(current, {
        method: curMethod, redirect: "manual",
        headers: { ...HEADERS, ...headers,
                   ...(cookie ? { Cookie: cookie } : {}) },
        body: curBody,
      });
      this.storeCookies(res, current);
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const location = res.headers.get("location");
        if (!location) return { res, url: current, text: await res.text() };
        await res.arrayBuffer().catch(() => {}); // drain
        current = new URL(location, current).toString();
        if (res.status !== 307 && res.status !== 308) {
          curMethod = "GET"; curBody = null;
        }
        continue;
      }
      return { res, url: current, text: await res.text() };
    }
    throw new Error("too many redirects during login");
  }
  async postForm(
    url: string,
    fields: Record<string, string>,
  ): Promise<SessionResponse> {
    return this.request(url, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded",
                 Referer: url },
      body: new URLSearchParams(fields).toString(),
    });
  }
  async postJson(
    url: string,
    obj: unknown,
    extraHeaders: Record<string, string> = {},
  ): Promise<SessionJsonResponse> {
    const res = await fetch(url, {
      method: "POST",
      headers: { ...HEADERS, "Content-Type": "application/json",
                 ...extraHeaders },
      body: JSON.stringify(obj),
    });
    const text = await res.text();
    let data: unknown = null;
    try { data = JSON.parse(text); } catch {}
    return { res, data };
  }
}

const parseCsrf = (html: string): string | null => {
  const m = html.match(/csrfToken(?:\\u0022|")\s*:\s*(?:\\u0022|")([^"\\]+)/);
  return m ? m[1] : null;
};
const pageSignals = (html: string): string[] => {
  const low = html.toLowerCase();
  return ["captcha", "recaptcha", "hcaptcha", "turnstile", "security key",
          "backup code", "incorrect", "invalid"]
    .filter((k) => low.includes(k));
};
function assertNoCaptcha(html: string, stage: string): void {
  const signals = pageSignals(html).filter((s) => s.includes("captcha") ||
    s === "turnstile");
  if (signals.length) {
    throw new Error(
      `Nord Account presented a bot check (${signals.join(", ")}) at ${stage}. ` +
      `Stopping without further attempts. Log in via the official web app ` +
      `once from this network, then retry, or use the manual state-seeding ` +
      `fallback in the README.`);
  }
}
function extractExchangeToken(url: string, html: string): string | null {
  const u = new URL(url);
  if (u.searchParams.get("exchange_token")) {
    return u.searchParams.get("exchange_token");
  }
  if (u.pathname.includes("nordaccount-login-success")) {
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length > 1) return parts.at(-1) ?? null;
  }
  const m = html.match(/exchange_token["'=:\s]+([A-Za-z0-9._-]{20,})/);
  return m ? m[1] : null;
}

// --- identity unlock via libsodium helper ------------------------------------
function unlockIdentity({
  salt, encryptedPrivateKey, publicKey, cloudPassword,
}: UnlockIdentityOptions): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const helper = path.join(path.dirname(fileURLToPath(import.meta.url)),
      "..", "..", "tools", "unlock-identity.py");
    const child = spawn("python3", [helper],
      { stdio: ["pipe", "pipe", "pipe"] });
    let out = "", err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    child.on("error", (e) => reject(new Error(
      `could not run identity unlock helper: ${e.message}`)));
    child.on("close", (code) => {
      if (code !== 0) {
        let msg = "identity unlock failed";
        try {
          const parsed: unknown = JSON.parse(err);
          if (isRecord(parsed) && typeof parsed.error === "string" &&
              parsed.error) {
            msg = parsed.error;
          }
        } catch {}
        return reject(new Error(msg));
      }
      try {
        const parsed: unknown = JSON.parse(out);
        if (!isRecord(parsed) ||
            typeof parsed.private_key_b64 !== "string") {
          throw new Error("missing private_key_b64");
        }
        resolve(Buffer.from(parsed.private_key_b64, "base64"));
      } catch {
        reject(new Error("identity unlock helper returned bad output"));
      }
    });
    child.stdin.end(JSON.stringify({
      salt_b64: salt, encrypted_private_key_b64: encryptedPrivateKey,
      public_key_b64: publicKey, cloud_password: cloudPassword,
    }));
  });
}

// RFC 6238 TOTP (SHA-1, 30s, 6 digits) from a base32 secret. Only used
// when NORDLOCKER_TOTP_SECRET is configured for unattended re-login.
export function totpCode(secret: string, nowMs = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = String(secret).toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0, value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new Error("TOTP secret is not valid base32");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const counter = Math.floor(nowMs / 30000);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", Buffer.from(bytes)).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const code = ((digest[offset] & 0x7f) << 24) |
    (digest[offset + 1] << 16) | (digest[offset + 2] << 8) |
    digest[offset + 3];
  return String(code % 1000000).padStart(6, "0");
}

// credentials (optional): {username, password, cloudPassword, totpSecret}
// from env/*_FILE for unattended login. Without it, prompts interactively.
// Either way: one password attempt, one TOTP attempt, no retries.
export async function runLogin({
  log = console.error,
  credentials = null,
  replaceExisting = false,
}: RunLoginOptions = {}): Promise<RunLoginResult> {
  if (!credentials && !process.stdin.isTTY) {
    throw new Error(
      "login is interactive: run it with a TTY, e.g. " +
      "`docker compose run --rm nordlocker-backup login`, or set " +
      "NORDLOCKER_USERNAME/NORDLOCKER_PASSWORD for unattended login");
  }
  const { configDir, tokenFile, identityFile, deviceKeyFile } = CONFIG_PATHS;
  fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  const existing = [tokenFile, identityFile, deviceKeyFile]
    .filter((f) => fs.existsSync(f));
  if (existing.length && !replaceExisting) {
    log("Existing login state found in /config. Continuing will REPLACE " +
        "it (a new device will be registered). Back up /config first if " +
        "the current state works.");
    const answer = await prompt("Type REPLACE to continue: ");
    if (answer !== "REPLACE") throw new Error("login cancelled");
  }

  const email = credentials?.username ||
    await prompt("Nord Account email: ");
  if (!email.includes("@")) throw new Error("that does not look like an email");

  // 1. Initiate PKCE-like login.
  const verifier = randomBytes(64).toString("hex");
  const challenge = createHash("sha256").update(verifier, "utf8").digest("hex");
  const session = new Session();
  const init = await session.postJson(`${API}/v1/users/oauth/login`, {
    challenge, preferred_flow: "login",
    login_success_redirect_uri:
      "https://nordaccount.com/product/nordlocker/login/success" +
      "?redirect_upon_open=1&redirect_uri=https://cloud.nordlocker.com/nordaccount-login-success",
    signup_success_redirect_uri:
      "https://nordaccount.com/product/nordlocker/signup/success" +
      "?redirect_upon_open=1&redirect_uri=https://cloud.nordlocker.com/nordaccount-signup-success",
    failure_redirect_uri: "https://nordaccount.com/product/nordlocker/login/error",
  });
  const initData = isRecord(init.data) ? init.data : null;
  const redirectUri = typeof initData?.redirect_uri === "string"
    ? initData.redirect_uri : null;
  const attempt = typeof initData?.attempt === "string"
    ? initData.attempt : null;
  if (!init.res.ok || !redirectUri || !attempt) {
    throw new Error(`login initiation failed: HTTP ${init.res.status}`);
  }
  let page = await session.request(redirectUri);
  assertNoCaptcha(page.text, "identifier step");
  let csrf = parseCsrf(page.text);
  if (!csrf) throw new Error("no CSRF token on identifier page; login flow may have changed");

  // 2. Identifier, then ONE password attempt.
  page = await session.postForm(page.url, { identifier: email, _csrf: csrf });
  assertNoCaptcha(page.text, "password step");
  if (!new URL(page.url).pathname.includes("/login/password")) {
    throw new Error(
      `unexpected page after identifier step (${new URL(page.url).pathname}); ` +
      `stopping before any credential submission`);
  }
  csrf = parseCsrf(page.text);
  if (!csrf) throw new Error("no CSRF token on password page; login flow may have changed");
  const password = credentials?.password ||
    await prompt("Nord Account password: ", { hidden: true });
  page = await session.postForm(page.url, { password, _csrf: csrf });
  assertNoCaptcha(page.text, "after password step");
  let pathname = new URL(page.url).pathname;

  // 3. MFA TOTP if required (one attempt).
  if (pathname.includes("/login/mfa")) {
    if (!pathname.includes("/login/mfa/otp")) {
      throw new Error(
        `account requires an MFA method this tool does not support ` +
        `(${pathname}). Only authenticator-app TOTP is implemented; use ` +
        `the manual state-seeding fallback in the README.`);
    }
    csrf = parseCsrf(page.text);
    if (!csrf) throw new Error("no CSRF token on MFA page; login flow may have changed");
    let code: string;
    if (credentials?.totpSecret) {
      code = totpCode(credentials.totpSecret);
    } else if (credentials) {
      throw new Error(
        "MFA is required but NORDLOCKER_TOTP_SECRET is not set. Run the " +
        "interactive login command once, or set the TOTP secret for " +
        "unattended re-login. Not retrying.");
    } else {
      code = await prompt("Authenticator TOTP code: ", { hidden: true });
    }
    page = await session.postForm(page.url, { code: code.trim(), _csrf: csrf });
    assertNoCaptcha(page.text, "after MFA step");
    pathname = new URL(page.url).pathname;
    if (pathname.includes("/login/mfa")) {
      throw new Error(
        "MFA code was not accepted. Stopping (no retries, to avoid " +
        "lockout). Wait for a fresh code and run login again.");
    }
  }

  // 4. "Trust this browser?" — decline (this is a headless container).
  if (pathname.includes("/login/browser/trust")) {
    csrf = parseCsrf(page.text);
    if (!csrf) throw new Error("no CSRF token on trust-browser page");
    page = await session.postForm(page.url, { event: "decline", _csrf: csrf });
    if (page.res.status === 429) {
      log("Rate-limited (429) on trust-browser step; waiting 45s, one retry…");
      await sleep(45000);
      page = await session.postForm(page.url, { event: "decline", _csrf: csrf });
    }
    pathname = new URL(page.url).pathname;
  }

  // 5. Exchange token -> access/renew tokens.
  const exchangeToken = extractExchangeToken(page.url, page.text);
  if (!exchangeToken) {
    const signals = pageSignals(page.text);
    throw new Error(
      `login did not complete (landed on ${pathname}` +
      `${signals.length ? `, page signals: ${signals.join(", ")}` : ""}). ` +
      `Wrong password is the usual cause. Stopping without retries.`);
  }
  const exchanged = await session.postJson(`${API}/v2/users/oauth/token`,
    { attempt, verifier, exchange_token: exchangeToken });
  if (!exchanged.res.ok || !isNordToken(exchanged.data)) {
    throw new Error(`token exchange failed: HTTP ${exchanged.res.status}`);
  }
  let tok: NordToken = exchanged.data;
  log(`Nord Account login OK. Access token expires ${tok.expires_at}; ` +
      `renew token expires ${tok.renew_expires_at} (auto-renewed while ` +
      `the container runs at least weekly).`);

  // 6. Identity + Cloud password unlock.
  const auth = { Authorization: `Bearer token:${tok.token}` };
  const currentRes = await fetch(`${API}/v2/users/current`,
    { headers: { ...HEADERS, ...auth } });
  const current: unknown = currentRes.ok ? await currentRes.json() : {};
  const idRes = await fetch(`${API}/v2/users/identities`,
    { headers: { ...HEADERS, ...auth } });
  if (!idRes.ok) throw new Error(`fetching identities failed: HTTP ${idRes.status}`);
  const identities: unknown = await idRes.json();
  const ident: unknown = Array.isArray(identities) ? identities[0] : null;
  const keys: unknown = isRecord(ident) ? ident.keys : null;
  const key: unknown = Array.isArray(keys) ? keys[0] : null;
  if (!isRecord(key) || typeof key.salt !== "string" || !key.salt ||
      typeof key.encrypted_private_key !== "string" ||
      !key.encrypted_private_key ||
      typeof key.public_key !== "string" || !key.public_key) {
    throw new Error(
      "no usable NordLocker identity found on this account. Set up " +
      "NordLocker (Cloud password) in the official app first.");
  }
  const cloudPassword = credentials?.cloudPassword ||
    await prompt(
      "NordLocker Cloud password (unlocks your identity key): ",
      { hidden: true });
  const identityKey: IdentityKey = {
    salt: key.salt,
    encrypted_private_key: key.encrypted_private_key,
    public_key: key.public_key,
  };
  const privateKey = await unlockIdentity({
    salt: identityKey.salt,
    encryptedPrivateKey: identityKey.encrypted_private_key,
    publicKey: identityKey.public_key, cloudPassword,
  });
  const publicKey = Buffer.from(
    identityKey.public_key.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  const currentUuidValue = isRecord(current) ? current.uuid : null;
  const currentUuid =
    typeof currentUuidValue === "string" && currentUuidValue
      ? currentUuidValue
      : typeof tok.user_uuid === "string" ? tok.user_uuid : null;
  if (!currentUuid) throw new Error("could not determine identity UUID");
  log("Identity unlocked with Cloud password.");

  // 7. Register this container as a device, bind token, verify unlock.
  log("Registering this container as a NordLocker device…");
  const core = await loadCore({ log: () => {} });
  core.Session.setToken(tok.token);
  try {
    core.Session.subscribe({
      nodesUpdated() {}, accessUpdated() {}, invitationsUpdated() {},
      unauthorized() { log("[event] unauthorized"); },
      backgroundError() {},
    });
  } catch {}
  const params: CoreSessionParams = {
    identityId: uuidToObj(currentUuid),
    persistentStoragePath: "/cache/nlcore",
    environment: core.Environment.PRODUCTION,
  };
  const reg = throwOnCoreError(
    await unwrapCoreResult<CoreRegisterDeviceValue>(
      core.Session.registerDevice(new Uint8Array(privateKey), params),
      "registerDevice"),
    "registerDevice");
  const deviceKey = reg?.value?.deviceKey;
  if (!deviceKey?.length) throw new Error("device registration returned no device key");
  const deviceKeyBuf = Buffer.from(new Uint8Array(deviceKey));
  const derived = core.Session.deriveDeviceId(new Uint8Array(deviceKeyBuf));
  const deviceId = uuidObjToString(derived?.value);
  if (deviceId && tok.device_id !== deviceId) {
    tok = await renewToken(tok, deviceId);
    core.Session.setToken(tok.token);
  }
  const unlock = throwOnCoreError(
    await unwrapCoreResult<CoreUnlockValue>(
      core.Session.unlock(new Uint8Array(deviceKeyBuf), params), "unlock"),
    "unlock");
  if (!unlock?.value?.userRootJournalId) {
    throw new Error("vault unlock returned no root journal; not saving state");
  }
  log("Device registered and vault unlock verified.");

  // 8. Persist state (mode 600). Device-key storage mode:
  //    sealed (default): device key sealed to identity public key;
  //      identity private key stored alongside (needed to unseal) —
  //      sealing then mainly protects against casual disclosure of one file.
  //    raw (NL_LOGIN_DEVICE_KEY_MODE=raw): raw device key stored, identity
  //      private key NOT stored. Compromise of /config then yields this
  //      device only, not the identity. See README security model.
  const mode = (process.env.NL_LOGIN_DEVICE_KEY_MODE || "sealed").toLowerCase();
  if (!["sealed", "raw"].includes(mode)) {
    throw new Error(`NL_LOGIN_DEVICE_KEY_MODE must be sealed or raw, got ${mode}`);
  }
  writeJson600(tokenFile, tok);
  if (mode === "sealed") {
    writeJson600(identityFile, {
      private_key_b64: privateKey.toString("base64"),
      public_key_b64: publicKey.toString("base64"),
      current_uuid: currentUuid,
    });
    writeJson600(deviceKeyFile,
      { sealed_device_key: sealDeviceKey(deviceKeyBuf, publicKey) });
  } else {
    writeJson600(identityFile, {
      public_key_b64: publicKey.toString("base64"),
      current_uuid: currentUuid,
    });
    writeJson600(deviceKeyFile,
      { device_key_b64: deviceKeyBuf.toString("base64") });
  }
  log(`Login state saved to /config (mode 600, device key: ${mode}). ` +
      `Passwords were not stored. Start the container and run the ` +
      `dummy-folder smoke test from the README before real data.`);
  return { expiresAt: tok.expires_at, renewExpiresAt: tok.renew_expires_at };
}
