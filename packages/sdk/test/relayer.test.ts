import { describe, expect, it, vi } from "vitest";
import {
  RelayerClient, RelayerOperationExpiredError, RelayerOperationFailedError, RelayerOperationPendingError, RelayerRequestError, prepareRelayerOperation,
} from "../src/relayer.js";
import { relayerRequestDigest } from "@ghostlink/common";

const id = "01".repeat(32);
const operation = () => prepareRelayerOperation("/snapshot", { wallet: "wallet", holding: "holding" }, id);
describe("recoverable relayer operations", () => {
  it("snapshots the exact submitted operation before a network failure or caller mutation", async () => {
    const original = operation(); let reject!: (error: Error) => void;
    const transport = vi.fn((_input: string | URL | Request, _init?: RequestInit) => new Promise<Response>((_resolve, fail) => { reject = fail; }));
    const pending = new RelayerClient("https://relayer.test", transport).submit(original);
    original.request.holding = "different"; original.requestIdHex = "02".repeat(32);
    reject(new Error("SYNTHETIC_PROVIDER_SECRET"));
    const error = await pending.catch(error => error);
    expect(error).toBeInstanceOf(RelayerOperationPendingError);
    expect(error.operation).toEqual(operation()); expect(error.message).not.toContain("SYNTHETIC_PROVIDER_SECRET");
    expect(JSON.parse(transport.mock.calls[0]![1]!.body as string).requestIdHex).toBe(id);
  });
  it("refuses mutation before sending and preserves recovery data after invalid or substituted receipts", async () => {
    const send = vi.fn(async () => Response.json({ requestIdHex: "02".repeat(32), state: "confirmed", signature: "1".repeat(64), slot: 50, confirmationStatus: "confirmed" }));
    const client = new RelayerClient("https://relayer.test", send), changed = operation();
    changed.request.wallet = "different";
    await expect(client.submit(changed)).rejects.toThrow("mutated"); expect(send).not.toHaveBeenCalled();
    await expect(client.submit(operation())).rejects.toMatchObject({ operation: operation() });
    send.mockImplementation(async () => Response.json({ requestIdHex: id, state: "confirmed", signature: "1".repeat(64) } as any));
    await expect(client.submit(operation())).rejects.toBeInstanceOf(RelayerOperationPendingError);
  });
  it("returns pending and failed receipts without misreporting confirmation", async () => {
    const send = vi.fn(async () => Response.json({ requestIdHex: id, state: "pending", signature: "1".repeat(64) }, { status: 202 }));
    const client = new RelayerClient("https://relayer.test", send);
    expect((await client.submit(operation())).state).toBe("pending");
    send.mockImplementation(async () => Response.json({ requestIdHex: id, state: "failed", signature: "1".repeat(64), slot: 50, confirmationStatus: "finalized" }, { status: 502 }));
    expect((await client.submit(operation())).state).toBe("failed");
  });
  it("keeps exact JSON identity across serialization and distinguishes routes and changed bodies", () => {
    const original = operation();
    expect(relayerRequestDigest("/snapshot", { holding: "holding", wallet: "wallet", requestIdHex: id })).toBe(original.digestHex);
    expect(relayerRequestDigest("/register", original.request)).not.toBe(original.digestHex);
    expect(relayerRequestDigest("/snapshot", { ...original.request, holding: "different" })).not.toBe(original.digestHex);
    expect(() => relayerRequestDigest("/snapshot", { amount: 1n })).toThrow("JSON");
  });
});

describe("relayer errors and settlement", () => {
  const confirmed = { requestIdHex: id, state: "confirmed", signature: "1".repeat(64), slot: 50, confirmationStatus: "confirmed" };
  it("tells a duplicate of an unsettled request from a reused request ID", async () => {
    for (const code of ["duplicate_request", "already_served", "request_conflict"]) {
      const send = vi.fn(async () => Response.json({ error: "refused", code }, { status: 409 }));
      const refused = await new RelayerClient("https://relayer.test", send).submit(operation()).catch((e: unknown) => e);
      expect(refused).toMatchObject({ status: 409, code });
    }
  });

  it("turns refusals into typed errors with the HTTP status, a stable code and the server's message", async () => {
    const send = vi.fn(async () => Response.json({ error: "that holding was snapshotted less than a minute ago", code: "snapshot_cooldown" }, { status: 429 }));
    const client = new RelayerClient("https://relayer.test", send);
    const refused = await client.submit(operation()).catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(RelayerRequestError);
    expect(refused).toMatchObject({ status: 429, code: "snapshot_cooldown", serverMessage: "that holding was snapshotted less than a minute ago",
      operation: operation() });
    expect((refused as Error).message).toContain("HTTP 429 snapshot_cooldown");
    // A relayer (or HTTP layer) without codes still yields one, from the status.
    send.mockImplementation(async () => Response.json({ error: "rate limited" }, { status: 429 }));
    await expect(client.submit(operation())).rejects.toMatchObject({ code: "rate_limited" });
    send.mockImplementation(async () => new Response("nope", { status: 422 }));
    await expect(client.submit(operation())).rejects.toMatchObject({ code: "simulation_failed", serverMessage: "" });
    send.mockImplementation(async () => Response.json({ error: "x", code: "made_up" }, { status: 418 }));
    await expect(client.submit(operation())).rejects.toMatchObject({ code: "unknown", status: 418 });
    // 5xx keeps the operation pending and still says why.
    send.mockImplementation(async () => Response.json({ error: "relayer daily budget exhausted", code: "budget_exhausted" }, { status: 503 }));
    const pending = await client.submit(operation()).catch((e: unknown) => e);
    expect(pending).toBeInstanceOf(RelayerOperationPendingError);
    expect(pending).toMatchObject({ status: 503, code: "budget_exhausted", serverMessage: "relayer daily budget exhausted" });
    send.mockImplementation(async () => Response.json({ error: "submission not found", code: "not_found" }, { status: 404 }));
    await expect(client.status(id)).rejects.toMatchObject({ name: "RelayerRequestError", code: "not_found" });
  });

  it("settles a pending operation, retrying only the same request, until confirmed or the deadline", async () => {
    const replies = [Response.json({ requestIdHex: id, state: "preparing" }, { status: 202 }),
      Response.json({ error: "relayer busy; retain the original request", code: "not_ready" }, { status: 503 }),
      Response.json({ requestIdHex: id, state: "pending", signature: "1".repeat(64) }),
      Response.json({ requestIdHex: id, state: "pending", signature: "1".repeat(64) }, { status: 202 }),
      Response.json(confirmed)];
    const send = vi.fn(async (_input: string | URL | Request, _init?: RequestInit) => replies.shift()!);
    const client = new RelayerClient("https://relayer.test", send);
    expect(await client.settle(operation(), { pollMs: 1 })).toMatchObject({ state: "confirmed" });
    const posts = send.mock.calls.filter(([, init]) => (init as RequestInit | undefined)?.method === "POST");
    expect(posts.map(([, init]) => JSON.parse(String((init as RequestInit).body)).requestIdHex)).toEqual([id, id]);
    send.mockImplementation(async () => Response.json({ requestIdHex: id, state: "unknown" }, { status: 202 }));
    const late = await client.settle(operation(), { timeoutMs: 20, pollMs: 5 }).catch((e: unknown) => e);
    expect(late).toBeInstanceOf(RelayerOperationPendingError);
    expect((late as RelayerOperationPendingError).operation).toEqual(operation());
    send.mockImplementation(async () => Response.json({ ...confirmed, state: "failed", confirmationStatus: "finalized" }, { status: 502 }));
    await expect(client.settle(operation())).rejects.toBeInstanceOf(RelayerOperationFailedError);
    send.mockImplementation(async () => Response.json({ error: "bad", code: "bad_request" }, { status: 400 }));
    await expect(client.settle(operation())).rejects.toBeInstanceOf(RelayerRequestError);
  });

  it("waits a whole minute by default without using up a relayer's 30 requests a minute", async () => {
    vi.useFakeTimers();
    try {
      // The worst case: every check is followed by a repeat of the request.
      const sentAt: number[] = [], start = Date.now(), slow = Response.json.bind(Response, { requestIdHex: id, state: "pending", signature: "1".repeat(64) }, { status: 202 });
      const send = vi.fn(async () => { sentAt.push(Date.now() - start); return slow(); });
      const waiting = new RelayerClient("https://relayer.test", send).settle(operation()).catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(await waiting).toBeInstanceOf(RelayerOperationPendingError);
      expect(sentAt.length).toBeLessThan(30);
      const checks = [...new Set(sentAt)];
      expect(checks.slice(0, 3)).toEqual([0, 500, 1_300]); // quick while most operations confirm
      expect(Math.max(...checks.slice(1).map((at, i) => at - checks[i]!))).toBeLessThanOrEqual(6_000);
      // A delay the caller chose stays as it is.
      send.mockClear(); sentAt.length = 0;
      const chosen = new RelayerClient("https://relayer.test", send).settle(operation(), { timeoutMs: 1_000, pollMs: 100 }).catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(1_000);
      expect(await chosen).toBeInstanceOf(RelayerOperationPendingError);
      expect(new Set(sentAt).size).toBe(11);
    } finally { vi.useRealTimers(); }
  });

  it("keeps a sent operation when status checks fail, whatever the failure", async () => {
    const pendingReceipt = { requestIdHex: id, state: "pending", signature: "1".repeat(64) };
    const failures: (() => Response)[] = [
      () => { throw new TypeError("fetch failed"); },
      () => Response.json({ error: "submission not found", code: "not_found" }, { status: 404 }),
      () => Response.json({ error: "bad", code: "bad_request" }, { status: 400 }),
      () => new Response("<html>", { status: 200 }),
    ];
    for (const failing of failures) {
      let statusCalls = 0;
      const send = vi.fn(async (_url: unknown, init?: RequestInit) => init?.method === "POST"
        ? Response.json(pendingReceipt, { status: 202 }) : statusCalls++ === 0 ? failing() : Response.json(confirmed));
      const client = new RelayerClient("https://relayer.test", send);
      await expect(client.settle(operation(), { pollMs: 1 })).resolves.toMatchObject({ state: "confirmed" });
      send.mockImplementation(async (_url: unknown, init?: RequestInit) => init?.method === "POST" ? Response.json(pendingReceipt, { status: 202 }) : failing());
      const late = await client.settle(operation(), { timeoutMs: 20, pollMs: 5 }).catch((e: unknown) => e);
      expect(late).toBeInstanceOf(RelayerOperationPendingError);
      expect(late).toMatchObject({ operation: operation(), receipt: pendingReceipt });
    }
  });

  it("treats a refused repeat of a sent operation as unknown, not as refused", async () => {
    let posts = 0;
    const send = vi.fn(async (_url: unknown, init?: RequestInit) => init?.method === "POST" && posts++ > 0
      ? Response.json({ error: "already registered", code: "simulation_failed" }, { status: 422 })
      : Response.json({ requestIdHex: id, state: "pending", signature: "1".repeat(64) }, { status: 202 }));
    const late = await new RelayerClient("https://relayer.test", send).settle(operation(), { timeoutMs: 20, pollMs: 5 }).catch((e: unknown) => e);
    expect(late).toBeInstanceOf(RelayerOperationPendingError);
    expect(late).toMatchObject({ code: "simulation_failed", operation: operation() });
  });

  it("ends at once when the relayer proves the packet never landed, and only then", async () => {
    const pending = { requestIdHex: id, state: "pending", signature: "1".repeat(64) };
    const unknown = (reason?: string) => ({ requestIdHex: id, state: "unknown", signature: "1".repeat(64), reason });
    const answers = (post: object, get: object) => vi.fn(async (_url: unknown, init?: RequestInit) =>
      Response.json(init?.method === "POST" ? post : get, { status: 202 }));
    const settle = (send: typeof fetch) => new RelayerClient("https://relayer.test", send).settle(operation(), { timeoutMs: 40, pollMs: 5 }).catch((e: unknown) => e);
    // Known on the first answer: this call sent nothing.
    const known = answers(unknown("expired_without_landing"), {});
    const first = await settle(known);
    expect(first).toBeInstanceOf(RelayerOperationExpiredError);
    expect(first).not.toBeInstanceOf(RelayerOperationPendingError);
    expect(first).toMatchObject({ name: "RelayerOperationExpiredError", operation: operation(), receipt: unknown("expired_without_landing"), alreadyExpired: true });
    expect(known).toHaveBeenCalledOnce();
    // Found out while waiting.
    const later = await settle(answers(pending, unknown("expired_without_landing")));
    expect(later).toMatchObject({ name: "RelayerOperationExpiredError", operation: operation(), alreadyExpired: false });
    // Without that proof it may still land, or may have landed: the operation stays pending.
    for (const reason of [undefined, "blockhash_expired_outcome_unavailable", "rpc_or_journal_evidence_unavailable"]) {
      for (const send of [answers(unknown(reason), unknown(reason)), answers(pending, unknown(reason))]) {
        expect(await settle(send), reason).toBeInstanceOf(RelayerOperationPendingError);
      }
    }
    // The reason counts only on an unknown receipt.
    expect(await settle(answers({ ...pending, reason: "expired_without_landing" }, { ...pending, reason: "expired_without_landing" }))).toBeInstanceOf(RelayerOperationPendingError);
  });

  it("gives up on an unanswered submission without losing it, and accepts a trailing slash", async () => {
    vi.useFakeTimers();
    try {
      const send = vi.fn((_url: string) => new Promise<Response>(() => undefined));
      const waiting = new RelayerClient("https://relayer.test/", send as unknown as typeof fetch).submit(operation()).catch((e: unknown) => e);
      await vi.advanceTimersByTimeAsync(30_000);
      expect(await waiting).toMatchObject({ name: "RelayerOperationPendingError", operation: operation() });
      expect(send.mock.calls[0]![0]).toBe("https://relayer.test/snapshot");
    } finally { vi.useRealTimers(); }
  });
});
