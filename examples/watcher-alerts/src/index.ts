/**
 * Example watcher alert forwarder: receives JSON alerts from services/watcher
 * (`NOTIFY_WEBHOOK`) on a private unguessable path and forwards a short,
 * readable message to a Telegram chat.
 *
 * Environment:
 *   WEBHOOK_PATH       — unguessable path starting with "/" (at least 16 chars)
 *   TELEGRAM_BOT_TOKEN — Telegram bot token from @BotFather (never logged)
 *   TELEGRAM_CHAT_ID   — target Telegram chat or channel ID
 *   TELEGRAM_API_BASE  — optional API base URL (default https://api.telegram.org)
 *   PORT               — listening port (default 8795)
 */
import { timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

export interface WatcherAlert {
  subject: string;
  eventId?: string;
  pocket?: string;
  signature?: string;
  observedSlot?: number | string;
  observedCommitment?: string;
  sessionExpirySlot?: string;
  changeId?: string;
  executableAt?: string;
  executableFromSlot?: string;
  usdE6?: string;
  hint?: string;
  [key: string]: unknown;
}

export interface TelegramSenderOptions {
  botToken: string;
  chatId: string;
  apiBaseUrl?: string;
  fetchFn?: typeof fetch;
}

export interface AlertServerOptions {
  webhookPath: string;
  send: (text: string) => Promise<void>;
  maxBodyBytes?: number;
  maxSeenEvents?: number;
  logger?: Pick<Console, "error">;
}

/** Formats a watcher JSON alert as a short, readable owner message. */
export function formatAlertMessage(alert: WatcherAlert): string {
  const lines = [`GhostLink alert: ${alert.subject}`];
  if (typeof alert.pocket === "string" && alert.pocket) {
    lines.push(`Pocket: ${alert.pocket}`);
  }
  if (typeof alert.sessionExpirySlot === "string" && alert.sessionExpirySlot) {
    lines.push(`Session expires at slot: ${alert.sessionExpirySlot}`);
  }
  if (typeof alert.changeId === "string" && alert.changeId) {
    lines.push(`Change #${alert.changeId}`);
  }
  if (typeof alert.executableAt === "string" && alert.executableAt) {
    const secs = Number(alert.executableAt);
    const utc = Number.isFinite(secs)
      ? `${new Date(secs * 1_000).toISOString().slice(0, 16).replace("T", " ")} UTC`
      : alert.executableAt;
    lines.push(`Executable not before: ${utc}`);
  }
  if (typeof alert.executableFromSlot === "string" && alert.executableFromSlot) {
    lines.push(`Executable from slot: ${alert.executableFromSlot}`);
  }
  if (typeof alert.usdE6 === "string" && /^\d+$/.test(alert.usdE6)) {
    const raw = BigInt(alert.usdE6);
    const whole = raw / 1_000_000n;
    const cents = ((raw % 1_000_000n) / 10_000n).toString().padStart(2, "0");
    lines.push(`Value: ~$${whole.toLocaleString("en-US")}.${cents}`);
  }
  if (typeof alert.signature === "string" && alert.signature) {
    lines.push(`Transaction: ${alert.signature}`);
  }
  if (typeof alert.hint === "string" && alert.hint) {
    lines.push(alert.hint);
  }
  lines.push("Note: provisional warning from a confirmed transaction, not proof of finality.");
  return lines.join("\n");
}

/** Sends a plain-text message via the Telegram Bot API without ever logging the token. */
export function createTelegramSender(options: TelegramSenderOptions): (text: string) => Promise<void> {
  const { botToken, chatId, apiBaseUrl = "https://api.telegram.org", fetchFn = fetch } = options;
  if (!botToken) throw new Error("TELEGRAM_BOT_TOKEN is required");
  if (!chatId) throw new Error("TELEGRAM_CHAT_ID is required");
  const base = apiBaseUrl.replace(/\/+$/, "");

  return async (text: string): Promise<void> => {
    try {
      const response = await fetchFn(`${base}/bot${botToken}/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          chat_id: chatId,
          text,
          disable_web_page_preview: true,
        }),
        signal: AbortSignal.timeout(10_000),
        redirect: "error",
      });
      await response.body?.cancel();
      if (!response.ok) throw new Error();
    } catch {
      // Never include the bot token or upstream URL in thrown errors.
      throw new Error("telegram delivery failed");
    }
  };
}

function samePath(actual: string, expected: string): boolean {
  const a = Buffer.from(actual, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

async function readBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) throw new Error("BODY_TOO_LARGE");
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * HTTP server that accepts watcher JSON alerts on `webhookPath`, deduplicates
 * repeated `eventId`s, and answers 200 only after `send()` succeeds.
 */
export function createAlertServer(options: AlertServerOptions): Server {
  const {
    webhookPath,
    send,
    maxBodyBytes = 65_536,
    maxSeenEvents = 10_000,
    logger = console,
  } = options;
  if (!webhookPath.startsWith("/") || webhookPath.length < 16) {
    throw new Error("WEBHOOK_PATH must start with '/' and be at least 16 characters");
  }

  const delivered = new Set<string>();
  const recordDelivered = (eventId: string) => {
    delivered.add(eventId);
    if (delivered.size > maxSeenEvents) {
      const oldest = delivered.values().next().value;
      if (oldest !== undefined) delivered.delete(oldest);
    }
  };

  return createServer(async (req, res) => {
    const writeJson = (status: number, body: Record<string, unknown>) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };

    const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
    if (!samePath(pathname, webhookPath)) {
      req.resume();
      return writeJson(404, { error: "not found" });
    }
    if (req.method !== "POST") {
      req.resume();
      return writeJson(405, { error: "method not allowed" });
    }

    let raw: string;
    try {
      raw = await readBody(req, maxBodyBytes);
    } catch (error) {
      if (error instanceof Error && error.message === "BODY_TOO_LARGE") {
        return writeJson(413, { error: "payload too large" });
      }
      return writeJson(400, { error: "could not read request body" });
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return writeJson(400, { error: "invalid JSON" });
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return writeJson(400, { error: "expected a JSON object" });
    }

    const alert = parsed as WatcherAlert;
    if (typeof alert.subject !== "string" || alert.subject.length === 0) {
      return writeJson(400, { error: "missing alert subject" });
    }

    const eventId = typeof alert.eventId === "string" && alert.eventId.length > 0 ? alert.eventId : undefined;
    if (eventId && delivered.has(eventId)) {
      return writeJson(200, { ok: true, duplicate: true });
    }

    try {
      await send(formatAlertMessage(alert));
    } catch {
      logger.error("watcher-alerts: upstream delivery failed; returning 502 so watcher retries");
      return writeJson(502, { error: "upstream delivery failed" });
    }

    if (eventId) recordDelivered(eventId);
    return writeJson(200, { ok: true });
  });
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isMain) {
  const webhookPath = process.env.WEBHOOK_PATH ?? "";
  const botToken = process.env.TELEGRAM_BOT_TOKEN ?? "";
  const chatId = process.env.TELEGRAM_CHAT_ID ?? "";
  const apiBaseUrl = process.env.TELEGRAM_API_BASE || "https://api.telegram.org";
  const port = Number(process.env.PORT ?? 8795);

  const send = createTelegramSender({ botToken, chatId, apiBaseUrl });
  const server = createAlertServer({ webhookPath, send });
  server.listen(port, "127.0.0.1", () => {
    console.log(`watcher-alerts listening on http://127.0.0.1:${port}`);
  });
}
