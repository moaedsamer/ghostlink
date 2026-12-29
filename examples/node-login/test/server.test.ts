import { readFileSync } from "node:fs";
import { once } from "node:events";
import { afterEach, describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes, loginChallengeDigest } from "@ghostlink/common";
import { appIdToBase58, softwareSession } from "@ghostlink/sdk";
import { MemoryAuthStore, SESSION_COOKIE, createLoginServer } from "../src/index.js";

const vectors = JSON.parse(readFileSync(new URL("../../../packages/common/fixtures/vectors.json", import.meta.url), "utf8"));
const fixture = JSON.parse(readFileSync(new URL("../../../circuits/keys/login_offchain_proof.json", import.meta.url), "utf8"));

const SITE = vectors.identity.origin as string;
const session = softwareSession(hexToBytes(vectors.identity.sessionSeed));
const expirySlot = BigInt(vectors.identity.expirySlot);
const signals = fixture.publicSignals as string[];
const currentSlot = expirySlot - 100n;

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const fn of cleanups.reverse()) await fn();
  cleanups.length = 0;
});

async function startFixture() {
  const stubFetch: typeof fetch = async (input) => {
    const url = String(input);
    if (url === "https://rpc.test") {
      return Response.json({ jsonrpc: "2.0", id: 1, result: Number(currentSlot) });
    }
    if (url === "https://indexer.test/roots/registry") {
      return Response.json({ tree: "registry", roots: [signals[0]], nextIndex: 1 });
    }
    if (url === "https://indexer.test/roots/census") {
      return Response.json({ tree: "census", roots: [signals[1]], nextIndex: 1 });
    }
    throw new Error(`unexpected fetch: ${url}`);
  };

  const store = new MemoryAuthStore();
  const server = createLoginServer(
    { siteOrigin: SITE, indexerUrl: "https://indexer.test", rpcUrl: "https://rpc.test", fetchFn: stubFetch },
    store,
  );
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("port unavailable");
  cleanups.push(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  return { baseUrl: `http://127.0.0.1:${addr.port}`, store };
}

async function makeSignedBody(baseUrl: string, overrideNonceHex?: string) {
  const nonceRes = await fetch(`${baseUrl}/api/ghostlink/nonce`, {
    method: "POST",
    headers: { origin: SITE },
  });
  expect(nonceRes.status).toBe(200);
  const { challengeId, nonce } = await nonceRes.json() as { challengeId: string; nonce: string };
  const sig = await session.sign(loginChallengeDigest(hexToBytes(overrideNonceHex ?? nonce)));
  return {
    challengeId,
    proof: fixture.proof,
    publicSignals: signals,
    key32Hex: bytesToHex(session.key32),
    expirySlot: expirySlot.toString(),
    signatureHex: bytesToHex(sig.signature),
  };
}

describe("node-login example", () => {
  it("completes nonce -> verify -> HttpOnly cookie -> /api/me -> sign-out", async () => {
    const { baseUrl } = await startFixture();

    const before = await fetch(`${baseUrl}/api/me`);
    expect(before.status).toBe(401);

    const body = await makeSignedBody(baseUrl);
    const verifyRes = await fetch(`${baseUrl}/api/ghostlink/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: SITE },
      body: JSON.stringify(body),
    });
    expect(verifyRes.status).toBe(200);
    const expectedAppId = appIdToBase58(vectors.identity.appId);
    expect(await verifyRes.json()).toEqual({ appId: expectedAppId });

    const setCookie = verifyRes.headers.get("set-cookie") ?? "";
    expect(setCookie).toMatch(new RegExp(`^${SESSION_COOKIE}=[0-9a-f]{64}; Path=/; HttpOnly; SameSite=Lax; Max-Age=20; Secure$`));
    const cookiePair = setCookie.split(";")[0]!;

    const meRes = await fetch(`${baseUrl}/api/me`, { headers: { cookie: cookiePair } });
    expect(meRes.status).toBe(200);
    expect(await meRes.json()).toEqual({ signedIn: true, appId: expectedAppId });

    const outRes = await fetch(`${baseUrl}/api/ghostlink/sign-out`, {
      method: "POST",
      headers: { origin: SITE, cookie: cookiePair },
    });
    expect(outRes.status).toBe(200);
    expect(outRes.headers.get("set-cookie")).toContain("Max-Age=0");

    const after = await fetch(`${baseUrl}/api/me`, { headers: { cookie: cookiePair } });
    expect(after.status).toBe(401);
  });

  it("refuses requests from another origin", async () => {
    const { baseUrl } = await startFixture();
    const body = await makeSignedBody(baseUrl);

    for (const [path, payload] of [
      ["/api/ghostlink/nonce", {}],
      ["/api/ghostlink/verify", body],
      ["/api/ghostlink/sign-out", {}],
    ] as const) {
      const evil = await fetch(`${baseUrl}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://evil.example" },
        body: JSON.stringify(payload),
      });
      expect(evil.status).toBe(403);
      expect(await evil.json()).toEqual({ code: "cross_origin" });
    }
  });

  it("refuses a used nonce on replay", async () => {
    const { baseUrl } = await startFixture();
    const body = await makeSignedBody(baseUrl);

    const first = await fetch(`${baseUrl}/api/ghostlink/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: SITE },
      body: JSON.stringify(body),
    });
    expect(first.status).toBe(200);

    const replay = await fetch(`${baseUrl}/api/ghostlink/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: SITE },
      body: JSON.stringify(body),
    });
    expect(replay.status).toBe(400);
    expect(await replay.json()).toEqual({ code: "unknown_challenge" });
  });

  it("refuses a wrong signature", async () => {
    const { baseUrl } = await startFixture();
    const body = await makeSignedBody(baseUrl, "ff".repeat(32));

    const res = await fetch(`${baseUrl}/api/ghostlink/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: SITE },
      body: JSON.stringify(body),
    });
    expect(res.status).toBe(401);
    expect(await res.json()).toEqual({ code: "bad_signature" });
  });

  it("refuses a body that is too large", async () => {
    const { baseUrl } = await startFixture();
    const res = await fetch(`${baseUrl}/api/ghostlink/verify`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: SITE },
      body: "x".repeat(20_000),
    });
    expect(res.status).toBe(413);
    expect(await res.json()).toEqual({ code: "body_too_large" });
  });
});
