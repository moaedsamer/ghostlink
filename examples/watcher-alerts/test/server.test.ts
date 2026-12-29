import { createServer, type Server } from "node:http";
import { once } from "node:events";
import { afterEach, describe, expect, it } from "vitest";
import { createAlertServer, createTelegramSender } from "../src/index.js";

const cleanups: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const fn of cleanups.reverse()) await fn();
  cleanups.length = 0;
});

async function listen(server: Server): Promise<string> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("server address unavailable");
  cleanups.push(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });
  return `http://127.0.0.1:${addr.port}`;
}

async function setupFixture() {
  const sent: { url: string; body: { chat_id: string; text: string } }[] = [];
  let telegramStatus = 200;

  const telegram = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    sent.push({
      url: req.url ?? "",
      body: JSON.parse(raw) as { chat_id: string; text: string },
    });
    res.writeHead(telegramStatus, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: telegramStatus === 200 }));
  });
  const telegramUrl = await listen(telegram);

  const botToken = "123456:SYNTHETIC-TEST-TOKEN-NEVER-LOG";
  const chatId = "-100999888";
  const webhookPath = "/webhook/unguessable-secret-path-0123456789";
  const errors: string[] = [];

  const send = createTelegramSender({ botToken, chatId, apiBaseUrl: telegramUrl });
  const app = createAlertServer({
    webhookPath,
    send,
    logger: { error: (...args: unknown[]) => { errors.push(args.map(String).join(" ")); } },
  });
  const baseUrl = await listen(app);

  return {
    baseUrl,
    webhookPath,
    botToken,
    chatId,
    sent,
    errors,
    setTelegramStatus: (status: number) => { telegramStatus = status; },
  };
}

const sampleAlert = {
  eventId: "evt-abc-001",
  subject: "Pocket change proposed — executable only after its timelock",
  pocket: "4xPocketExample11111111111111111111111111111",
  changeId: "2",
  executableAt: "1700086400",
  executableFromSlot: "226000",
  signature: "5xSigExample1111111111111111111111111111111111111111111111111",
  observedSlot: 10_000,
  observedCommitment: "confirmed",
  hint: "If this was not you, cancel it or sweep home now.",
};

describe("watcher-alerts example", () => {
  it("forwards a watcher alert as a readable Telegram message with provisional note and signature", async () => {
    const f = await setupFixture();
    const res = await fetch(`${f.baseUrl}${f.webhookPath}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(sampleAlert),
    });

    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
    expect(f.sent).toHaveLength(1);
    expect(f.sent[0]!.url).toBe(`/bot${f.botToken}/sendMessage`);
    expect(f.sent[0]!.body.chat_id).toBe(f.chatId);
    expect(f.sent[0]!.body.text).toContain(sampleAlert.subject);
    expect(f.sent[0]!.body.text).toContain(sampleAlert.pocket);
    expect(f.sent[0]!.body.text).toContain(sampleAlert.signature);
    expect(f.sent[0]!.body.text).toMatch(/confirmed transaction, not proof of finality/i);
  });

  it("deduplicates a repeated alert with the same eventId", async () => {
    const f = await setupFixture();
    const first = await fetch(`${f.baseUrl}${f.webhookPath}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(sampleAlert),
    });
    const second = await fetch(`${f.baseUrl}${f.webhookPath}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(sampleAlert),
    });

    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    expect(await second.json()).toEqual({ ok: true, duplicate: true });
    expect(f.sent).toHaveLength(1);
  });

  it("returns 502 on failed Telegram delivery without leaking the bot token, then succeeds on retry", async () => {
    const f = await setupFixture();
    f.setTelegramStatus(500);

    const failed = await fetch(`${f.baseUrl}${f.webhookPath}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(sampleAlert),
    });
    const failedBody = await failed.text();

    expect(failed.status).toBe(502);
    expect(failedBody).not.toContain(f.botToken);
    expect(f.errors.join("\n")).not.toContain(f.botToken);
    expect(f.sent).toHaveLength(1);

    // Retry with the same eventId once Telegram recovers.
    f.setTelegramStatus(200);
    const retried = await fetch(`${f.baseUrl}${f.webhookPath}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(sampleAlert),
    });
    expect(retried.status).toBe(200);
    expect(f.sent).toHaveLength(2);
  });

  it("refuses requests to the wrong webhook path with 404", async () => {
    const f = await setupFixture();
    const res = await fetch(`${f.baseUrl}/webhook/wrong-path`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(sampleAlert),
    });

    expect(res.status).toBe(404);
    expect(f.sent).toHaveLength(0);
  });
});
