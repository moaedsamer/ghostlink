/**
 * Minimal plain Node.js backend for "Continue with GhostLink".
 *
 * Routes:
 *   POST /api/ghostlink/nonce    — issues a single-use 32-byte challenge nonce
 *   POST /api/ghostlink/verify   — verifies signature + Groth16 proof, sets HttpOnly session cookie
 *   GET  /api/me                 — returns the signed-in site-scoped appId
 *   POST /api/ghostlink/sign-out — ends the session and clears the cookie
 */
import { createHmac, randomBytes } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { bytesToHex, requestJson, slotsToDuration } from "@ghostlink/common";
import { appIdToBase58, parseHandoffSignIn } from "@ghostlink/sdk";
import { verifyLogin, verifyLoginChallenge } from "@ghostlink/verify";

export const SESSION_COOKIE = "ghostlink_session";
export const CHALLENGE_TTL_MS = 120_000;
export const MAX_BODY_BYTES = 16_384;
const MAX_SESSION_SECONDS = 3_600;
const MAX_USED_CHALLENGES = 100_000;
const MAX_SESSIONS = 10_000;

export interface NodeLoginConfig {
  siteOrigin: string;
  indexerUrl: string;
  rpcUrl: string;
  maxSessionSlots?: bigint;
  maxBodyBytes?: number;
  fetchFn?: typeof fetch;
}

export interface SessionRecord {
  appId: string;
  expiresAt: number;
}

export class MemoryAuthStore {
  readonly #key = randomBytes(32);
  readonly #used = new Map<string, number>();
  readonly #sessions = new Map<string, SessionRecord>();

  issue(now = Date.now()): { challengeId: string; nonce: Uint8Array } {
    const challengeId = (now + CHALLENGE_TTL_MS).toString(16).padStart(12, "0") + randomBytes(32).toString("hex");
    return { challengeId, nonce: this.#deriveNonce(challengeId) };
  }

  nonce(challengeId: string, now = Date.now()): Uint8Array | undefined {
    if (!/^[0-9a-f]{76}$/.test(challengeId)) return undefined;
    const expiresAt = Number.parseInt(challengeId.slice(0, 12), 16);
    if (expiresAt <= now || expiresAt > now + CHALLENGE_TTL_MS || this.#used.has(challengeId)) return undefined;
    return this.#deriveNonce(challengeId);
  }

  consume(challengeId: string, now = Date.now()): boolean {
    if (this.nonce(challengeId, now) === undefined) return false;
    for (const [id, exp] of this.#used) if (exp <= now) this.#used.delete(id);
    if (this.#used.size >= MAX_USED_CHALLENGES) return false;
    this.#used.set(challengeId, Number.parseInt(challengeId.slice(0, 12), 16));
    return true;
  }

  createSession(appId: string, ttlSeconds: number, now = Date.now()): string {
    for (const [id, s] of this.#sessions) if (s.expiresAt <= now) this.#sessions.delete(id);
    if (this.#sessions.size >= MAX_SESSIONS) {
      const oldest = this.#sessions.keys().next().value;
      if (oldest !== undefined) this.#sessions.delete(oldest);
    }
    const id = randomBytes(32).toString("hex");
    this.#sessions.set(id, { appId, expiresAt: now + ttlSeconds * 1_000 });
    return id;
  }

  getSession(id: string | undefined, now = Date.now()): SessionRecord | undefined {
    if (!id) return undefined;
    const record = this.#sessions.get(id);
    if (!record) return undefined;
    if (record.expiresAt <= now) {
      this.#sessions.delete(id);
      return undefined;
    }
    return record;
  }

  deleteSession(id: string | undefined): void {
    if (id) this.#sessions.delete(id);
  }

  #deriveNonce(challengeId: string): Uint8Array {
    return new Uint8Array(createHmac("sha256", this.#key).update(challengeId).digest());
  }
}

export function readSessionCookie(cookieHeader: string | undefined): string | undefined {
  for (const part of (cookieHeader ?? "").split(";")) {
    const [name, ...rest] = part.trim().split("=");
    if (name === SESSION_COOKIE) return rest.join("=") || undefined;
  }
  return undefined;
}

function sessionCookieHeader(value: string, maxAgeSeconds: number, secure: boolean): string {
  return `${SESSION_COOKIE}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure ? "; Secure" : ""}`;
}

async function readBody(req: IncomingMessage, maxBytes: number): Promise<string | null> {
  const declared = Number(req.headers["content-length"] ?? 0);
  if (Number.isFinite(declared) && declared > maxBytes) {
    req.resume();
    return null;
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      req.resume();
      return null;
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function fetchCurrentSlot(rpcUrl: string, fetchFn: typeof fetch): Promise<bigint> {
  const { ok, body } = await requestJson(fetchFn, rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getSlot", params: [{ commitment: "confirmed" }] }),
  });
  const slot = (body as { result?: unknown } | null)?.result;
  if (!ok || typeof slot !== "number" || !Number.isSafeInteger(slot) || slot < 0) {
    throw new Error("RPC getSlot failed");
  }
  return BigInt(slot);
}

export function createLoginServer(config: NodeLoginConfig, store = new MemoryAuthStore()): Server {
  const maxBodyBytes = config.maxBodyBytes ?? MAX_BODY_BYTES;
  const maxSessionSlots = config.maxSessionSlots ?? 216_000n;
  const fetchFn = config.fetchFn ?? fetch;
  const secureCookie = config.siteOrigin.startsWith("https://");

  return createServer(async (req, res) => {
    const sendJson = (status: number, body: Record<string, unknown>, extraHeaders: Record<string, string> = {}) => {
      res.writeHead(status, {
        "content-type": "application/json",
        "cache-control": "no-store",
        ...extraHeaders,
      });
      res.end(JSON.stringify(body));
    };

    const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;

    if (req.method === "GET" && pathname === "/api/me") {
      const id = readSessionCookie(req.headers.cookie);
      const session = store.getSession(id);
      if (!session) return sendJson(401, { signedIn: false });
      return sendJson(200, { signedIn: true, appId: session.appId });
    }

    if (req.method !== "POST") {
      req.resume();
      return sendJson(404, { code: "not_found" });
    }

    // Refuse cross-origin POSTs (login/sign-out CSRF).
    if (req.headers.origin !== config.siteOrigin) {
      req.resume();
      return sendJson(403, { code: "cross_origin" });
    }

    if (pathname === "/api/ghostlink/nonce") {
      req.resume();
      const { challengeId, nonce } = store.issue();
      return sendJson(200, { challengeId, nonce: bytesToHex(nonce) });
    }

    if (pathname === "/api/ghostlink/sign-out") {
      req.resume();
      store.deleteSession(readSessionCookie(req.headers.cookie));
      return sendJson(200, { ok: true }, { "set-cookie": sessionCookieHeader("", 0, secureCookie) });
    }

    if (pathname !== "/api/ghostlink/verify") {
      req.resume();
      return sendJson(404, { code: "not_found" });
    }

    const raw = await readBody(req, maxBodyBytes);
    if (raw === null) return sendJson(413, { code: "body_too_large" });

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return sendJson(400, { code: "malformed_request" });
    }

    const challengeId = (parsed as { challengeId?: unknown } | null)?.challengeId;
    const signIn = parseHandoffSignIn(parsed);
    if (typeof challengeId !== "string" || !signIn) {
      return sendJson(400, { code: "malformed_request" });
    }

    const nonce = store.nonce(challengeId);
    if (!nonce) return sendJson(400, { code: "unknown_challenge" });

    if (!verifyLoginChallenge({ key32: signIn.key32, nonce, signature: signIn.signature })) {
      return sendJson(401, { code: "bad_signature" });
    }

    if (!store.consume(challengeId)) {
      return sendJson(400, { code: "unknown_challenge" });
    }

    let currentSlot: bigint;
    try {
      currentSlot = await fetchCurrentSlot(config.rpcUrl, fetchFn);
    } catch {
      return sendJson(503, { code: "rpc_unavailable" });
    }

    const verified = await verifyLogin({
      proof: signIn.proof,
      publicSignals: signIn.publicSignals,
      expectedDomain: config.siteOrigin,
      roots: config.indexerUrl,
      fetchFn,
      expect: {
        session: {
          key32: signIn.key32,
          expirySlot: signIn.expirySlot,
          currentSlot,
          maxSessionSlots,
        },
      },
    });
    if (!verified.ok) {
      const status = ["server_configuration", "roots_unavailable", "invalid_expectation"].includes(verified.code) ? 503 : 401;
      return sendJson(status, { code: verified.code });
    }

    const appId = appIdToBase58(verified.appId);
    const maxAgeSeconds = Math.max(
      1,
      Math.min(MAX_SESSION_SECONDS, Math.floor(slotsToDuration(signIn.expirySlot - currentSlot) / 1_000)),
    );
    const sessionId = store.createSession(appId, maxAgeSeconds);
    return sendJson(200, { appId }, {
      "set-cookie": sessionCookieHeader(sessionId, maxAgeSeconds, secureCookie),
    });
  });
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const port = Number(process.env.PORT ?? 3002);
  const siteOrigin = process.env.SITE_ORIGIN ?? `http://localhost:${port}`;
  const indexerUrl = process.env.GHOSTLINK_INDEXER_URL ?? "http://127.0.0.1:8787";
  const rpcUrl = process.env.GHOSTLINK_RPC_URL ?? "http://127.0.0.1:8899";
  const server = createLoginServer({ siteOrigin, indexerUrl, rpcUrl });
  server.listen(port, "127.0.0.1", () => {
    console.log(`node-login example listening on http://127.0.0.1:${port} (origin ${siteOrigin})`);
  });
}
