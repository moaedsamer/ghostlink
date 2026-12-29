import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingHttpHeaders, type RequestListener } from "node:http";
import { once } from "node:events";
import { expect, it } from "vitest";
import { WebhookNotifier, signWebhookPayload } from "../src/index.js";
import { stateWorld } from "./state-fixture.js";

async function endpoint(handler: RequestListener) {
  const server = createServer(handler); server.listen(0, "127.0.0.1"); await once(server, "listening");
  const address = server.address(); if (!address || typeof address === "string") throw new Error();
  return { url: `http://127.0.0.1:${address.port}`,
    async close() { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); } };
}

it("refuses redirects instead of forwarding notifications to an unapproved destination", async () => {
  let forwarded = 0;
  const other = await endpoint((req, res) => { forwarded++; req.resume(); res.end(); });
  const approved = await endpoint((req, res) => { req.resume(); res.writeHead(307, { location: other.url }); res.end(); });
  try {
    await expect(new WebhookNotifier(approved.url).notify("fixture", { signature: "synthetic" })).rejects.toThrow(/notification delivery failed/);
    expect(forwarded).toBe(0);
  } finally { await approved.close(); await other.close(); }
});

it("closes an unused streaming response and keeps failed-delivery diagnostics private", async () => {
  let closed = false;
  const receiver = await endpoint((req, res) => {
    req.resume(); res.on("close", () => { closed = true; });
    res.writeHead(200); res.write("unneeded response kept open");
  });
  try {
    await new WebhookNotifier(receiver.url).notify("fixture", {});
    await expect.poll(() => closed, { timeout: 1000 }).toBe(true);
    const marker = "SYNTHETIC_WEBHOOK_SECRET";
    const notifier = new WebhookNotifier(receiver.url, (async () => { throw new Error(marker); }) as typeof fetch);
    const error = await notifier.notify("fixture", {}).catch(error => error);
    expect(String(error)).not.toContain(marker);
  } finally { await receiver.close(); }
});

it("signs webhook payloads with HMAC-SHA256 and a timestamp when a secret is set, and leaves unsigned requests unchanged", async () => {
  const received: { headers: IncomingHttpHeaders; rawBody: string }[] = [];
  const receiver = await endpoint(async (req, res) => {
    let rawBody = "";
    for await (const chunk of req) rawBody += chunk;
    received.push({ headers: req.headers, rawBody });
    res.writeHead(200); res.end();
  });
  try {
    // Without a secret, no signing headers are sent.
    await new WebhookNotifier(receiver.url).notify("unsigned alert", { pocket: "p1" });
    expect(received[0]!.headers["x-ghostlink-timestamp"]).toBeUndefined();
    expect(received[0]!.headers["x-ghostlink-signature"]).toBeUndefined();

    // With a >=32-byte secret, X-GhostLink-Timestamp and X-GhostLink-Signature: v1=<hex> are sent.
    const secret = "s".repeat(32);
    const notifier = new WebhookNotifier(receiver.url, fetch, { secret, now: () => 1_700_000_123 });
    await notifier.notify("signed alert", { pocket: "p1", eventId: "evt-123" });

    const signed = received[1]!;
    const ts = signed.headers["x-ghostlink-timestamp"];
    const sig = signed.headers["x-ghostlink-signature"];
    expect(ts).toBe("1700000123");
    expect(sig).toMatch(/^v1=[0-9a-f]{64}$/);
    expect(signed.headers["x-ghostlink-delivery"]).toBe("evt-123");

    const expected = Buffer.from(createHmac("sha256", secret).update(`${ts}.${signed.rawBody}`).digest("hex"), "utf8");
    const actual = Buffer.from(String(sig).slice(3), "utf8");
    expect(actual.length).toBe(expected.length);
    expect(timingSafeEqual(actual, expected)).toBe(true);
    expect(sig).toBe(signWebhookPayload(secret, String(ts), signed.rawBody));
  } finally { await receiver.close(); }
});

it("refuses webhook signing secrets shorter than 32 bytes without leaking the value", () => {
  for (const bad of ["", "short-secret-S3CRET", "a".repeat(31)]) {
    let message = "";
    try { new WebhookNotifier("http://127.0.0.1:8799/hook", fetch, { secret: bad }); }
    catch (error) { message = (error as Error).message; }
    expect(message).toMatch(/at least 32 bytes/);
    if (bad) expect(message).not.toContain(bad);
  }
});

it("keeps the same delivery ID across retries while signing each attempt", async () => {
  const attempts: { headers: IncomingHttpHeaders; rawBody: string; parsed: Record<string, unknown> }[] = [];
  const receiver = await endpoint(async (req, res) => {
    let rawBody = "";
    for await (const chunk of req) rawBody += chunk;
    attempts.push({ headers: req.headers, rawBody, parsed: JSON.parse(rawBody) as Record<string, unknown> });
    res.writeHead(attempts.length === 1 ? 500 : 200);
    res.end();
  });
  const world = stateWorld();
  let timestamp = 1_700_000_500;
  try {
    const secret = "k".repeat(32);
    const notifier = new WebhookNotifier(receiver.url, fetch, { secret, now: () => timestamp });
    const db = world.open();
    const watcher = world.watcher(db, notifier);
    await expect(watcher.tick()).rejects.toThrow(/notification delivery failed/);
    expect(attempts).toHaveLength(1);

    // Retry after advancing time past the retry delay.
    world.advance(10_000);
    timestamp += 10;
    const retryWatcher = world.watcher(db, notifier);
    await retryWatcher.tick();
    expect(attempts).toHaveLength(2);

    const first = attempts[0]!, second = attempts[1]!;
    expect(typeof first.parsed.eventId).toBe("string");
    expect(second.parsed.eventId).toBe(first.parsed.eventId);
    expect(first.headers["x-ghostlink-delivery"]).toBe(first.parsed.eventId);
    expect(second.headers["x-ghostlink-delivery"]).toBe(first.parsed.eventId);
    expect(first.rawBody).toBe(second.rawBody);

    for (const attempt of attempts) {
      const ts = String(attempt.headers["x-ghostlink-timestamp"]);
      expect(attempt.headers["x-ghostlink-signature"]).toBe(signWebhookPayload(secret, ts, attempt.rawBody));
    }
    expect(first.headers["x-ghostlink-timestamp"]).toBe("1700000500");
    expect(second.headers["x-ghostlink-timestamp"]).toBe("1700000510");
  } finally {
    world.cleanup();
    await receiver.close();
  }
});
