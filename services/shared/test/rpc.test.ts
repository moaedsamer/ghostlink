import { createServer, type ServerResponse } from "node:http";
import { once } from "node:events";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Connection, Keypair, SystemProgram, Transaction } from "@solana/web3.js";
import bs58 from "bs58";
import { RpcPoolError, createRpcPool, isOversized, onOneEndpoint } from "../src/rpc.js";

const genesisHash = Keypair.generate().publicKey.toBase58();
const signature = bs58.encode(new Uint8Array(64).fill(1));
const cleanups: (() => Promise<unknown> | void)[] = [];
afterEach(async () => { for (const close of cleanups.splice(0).reverse()) await close(); });
type Call = { jsonrpc: string; id: string | number; method: string; params: any[] };
async function provider(work: (r: Call, res: ServerResponse) => unknown, genesis = genesisHash) {
  const calls: Call[] = [];
  const server = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const request = JSON.parse(raw) as Call; calls.push(request);
    if (request.method === "getGenesisHash") return reply(res, request, genesis);
    await work(request, res);
  });
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  cleanups.push(async () => { server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); });
  const address = server.address(); if (!address || typeof address === "string") throw new Error();
  return { url: `http://127.0.0.1:${address.port}?key=PRIVATE_TEST_VALUE`, calls };
}
function reply(res: ServerResponse, request: Call, result: unknown) {
  res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ jsonrpc: "2.0", id: request.id, result }));
}
function pool(endpoints: { url: string }[], config: Partial<Parameters<typeof createRpcPool>[0]> = {}) {
  const p = createRpcPool({ genesisHash, endpoints, endpointTimeoutMs: 250, requestTimeoutMs: 1000, pollIntervalMs: 10, ...config });
  cleanups.push(() => p.close()); return p;
}
function signedPacket() {
  const signer = Keypair.generate();
  const tx = new Transaction({ feePayer: signer.publicKey, recentBlockhash: genesisHash }).add(
    SystemProgram.transfer({ fromPubkey: signer.publicKey, toPubkey: Keypair.generate().publicKey, lamports: 1 }));
  tx.sign(signer); return tx.serialize();
}

describe("operator HTTP RPC failover", () => {
  it("quarantines a wrong genesis before any business request and sanitizes health", async () => {
    const wrong = await provider(() => { throw new Error("must never send"); }, Keypair.generate().publicKey.toBase58());
    const good = await provider((r, res) => reply(res, r, 20));
    const p = pool([wrong, good]);
    expect(await p.connection.getSlot()).toBe(20);
    expect(await p.connection.getSlot()).toBe(20);
    expect(wrong.calls.map(c => c.method)).toEqual(["getGenesisHash"]);
    expect(p.status().endpoints[0]?.state).toBe("quarantined");
    expect(JSON.stringify(p.status())).not.toContain("PRIVATE_TEST_VALUE");
    expect(p.connection.rpcEndpoint).toBe("https://ghostlink-rpc.invalid");
  });

  it.each(["timeout", "http", "unhealthy", "malformed", "oversized"])("recovers from %s without leaking provider diagnostics", async mode => {
    const bad = await provider((r, res) => {
      if (mode === "timeout") return;
      if (mode === "http") { res.writeHead(429); res.end("PRIVATE_TEST_VALUE"); return; }
      if (mode === "oversized") { res.end("x".repeat(2048)); return; }
      res.end(mode === "unhealthy" ? JSON.stringify({ jsonrpc: "2.0", id: r.id, error: { code: -32005, message: "PRIVATE_TEST_VALUE" } }) : "PRIVATE_TEST_VALUE");
    });
    const good = await provider((r, res) => reply(res, r, 12));
    const p = pool([bad, good], { maxResponseBytes: 1024 });
    expect(await p.connection.getSlot()).toBe(12);
    expect(p.status().preferred).toBe(1);
    expect(JSON.stringify(p.status())).not.toContain("PRIVATE_TEST_VALUE");
    expect(bad.calls.filter(c => c.method === "getSlot")).toHaveLength(1);
  });

  it("keeps healthy endpoints in service when the requested account is simply too large", async () => {
    const answer = (r: Call, res: ServerResponse) => reply(res, r, r.method === "getSlot" ? 20 : { context: { slot: 20 }, value: "x".repeat(4096) });
    const providers = [await provider(answer), await provider(answer), await provider(answer)], p = pool(providers, { maxResponseBytes: 1024 });
    for (let i = 0; i < 5; i++) await expect(p.connection.getAccountInfo(Keypair.generate().publicKey)).rejects.toThrow("RPC pool oversized");
    expect(p.status().endpoints).toEqual([0, 1, 2].map(index => ({ index, failures: 0, reason: undefined, state: "available" })));
    expect(await p.connection.getSlot()).toBe(20);
    // One other endpoint is asked, never the whole pool.
    expect(providers.map(v => v.calls.filter(c => c.method === "getAccountInfo").length)).toEqual([5, 5, 0]);
  });

  const absurd = 9_000_000_000, address = Keypair.generate().publicKey;
  /** Answers `slot()` everywhere, except `claims` in turn as the context of account reads. */
  async function cluster(slot: () => number, claims: number[] = []) {
    return provider((r, res) => reply(res, r, r.method === "getSlot" ? slot() : { context: { slot: claims.shift() ?? slot() }, value: null }));
  }
  it.each([["after normal replies", true], ["as the very first reply", false]])("refuses one absurd slot number %s and keeps every endpoint usable", async (_name, warm) => {
    const faulty = await cluster(() => 101, [...(warm ? [100] : []), absurd]), honest = await cluster(() => 102);
    const p = pool([faulty, honest]);
    if (warm) expect((await p.connection.getAccountInfoAndContext(address)).context.slot).toBe(100);
    // The caller never sees the number either, so it cannot become a service's own floor.
    expect((await p.connection.getAccountInfoAndContext(address)).context.slot).toBe(102);
    expect(p.status().floors.confirmed).toBe(102);
    expect(p.status().endpoints.map(e => e.reason)).toEqual(["implausible", undefined]);
    expect(await p.connection.getSlot()).toBe(102);
  });
  it.each([["after normal replies", true], ["as the very first reply", false]])("recovers when its only endpoint sends one absurd slot number %s", async (_name, warm) => {
    const p = pool([await cluster(() => 101, [...(warm ? [100] : []), absurd])]);
    if (warm) await p.connection.getAccountInfoAndContext(address);
    await expect(p.connection.getAccountInfoAndContext(address)).rejects.toThrow("RPC pool unavailable");
    await vi.waitFor(async () => expect((await p.connection.getAccountInfoAndContext(address)).context.slot).toBe(101), { timeout: 3000, interval: 100 });
  });
  it("bounds how far one endpoint can move the floor in small steps", async () => {
    let claimed = 100;
    const p = pool([await cluster(() => 100, Array.from({ length: 200 }, () => claimed += 100)), await cluster(() => 101)]);
    for (let i = 0; i < 40; i++) await p.connection.getAccountInfoAndContext(address).catch(() => {});
    expect(p.status().floors.confirmed).toBeLessThan(400); // The other endpoint is usable again within about two minutes.
  });
  it("accepts a large advance that elapsed time or another endpoint explains", async () => {
    let slot = 100; const clock = vi.spyOn(Date, "now"); cleanups.push(() => clock.mockRestore());
    const first = await cluster(() => slot), second = await cluster(() => slot), p = pool([first, second]);
    await p.connection.getAccountInfoAndContext(address); const asked = () => [first, second].flatMap(v => v.calls).filter(c => c.method === "getSlot").length, before = asked();
    const start = Date.now(); clock.mockImplementation(() => start + 3_600_000); slot = 9100; // An idle hour at the usual speed: one question.
    expect((await p.connection.getAccountInfoAndContext(address)).context.slot).toBe(9100); expect(asked()).toBe(before + 1);
    slot = 1_000_000; // Unexplained, but both endpoints say so.
    expect((await p.connection.getAccountInfoAndContext(address)).context.slot).toBe(1_000_000); expect(asked()).toBe(before + 2);
    expect((await p.connection.getAccountInfoAndContext(address)).context.slot).toBe(1_000_000); expect(asked()).toBe(before + 2); // Not on every request.
  });

  /** Simulated time, and providers whose slot is a function of the seconds passed. */
  function simulated() {
    const start = Date.now(), clock = vi.spyOn(Date, "now"); cleanups.push(() => clock.mockRestore());
    const time = { seconds: 0 }; clock.mockImplementation(() => start + time.seconds * 1000);
    const node = async (slot: (seconds: number) => number, healthy = true) => {
      const state = { down: false }, p = await provider((r, res) => {
        if (state.down) return res.destroy();
        if (r.method === "getHealth") return healthy ? reply(res, r, "ok") : res.end(JSON.stringify({ jsonrpc: "2.0", id: r.id, error: { code: -32005, message: "Node is behind by 200 slots" } }));
        const at = Math.floor(slot(time.seconds)); reply(res, r, r.method === "getSlot" ? at : { context: { slot: at }, value: null });
      });
      return Object.assign(p, { state });
    };
    return { time, node };
  }
  // Asked again within one simulated instant, a working node has moved on by a slot.
  const moving = (rate: number) => { let last = -1, calls = 0; return (seconds: number) => { if (seconds !== last) { last = seconds; calls = 0; } return 10_000 + seconds * rate + calls++; }; };
  it.each([2.5, 4.6])("asks another endpoint before a clock that runs fast leaves honest ones behind (%s slots a second)", async rate => {
    const { time, node } = simulated();
    const fast = await node(seconds => 10_000 + seconds * 9.9), honest = await node(moving(rate)), p = pool([fast, honest]);
    const read = () => p.connection.getAccountInfoAndContext(address).then(r => r.context.slot, () => undefined);
    let lead = 0, outage = 0, answered = 0;
    for (; time.seconds < 600; time.seconds += 3) {
      if (await read() === undefined) outage = Math.max(outage, time.seconds - answered); else answered = time.seconds;
      lead = Math.max(lead, p.status().floors.confirmed - (10_000 + time.seconds * rate));
    }
    expect(lead).toBeLessThan(400); expect(outage).toBeLessThan(180); // Not for as long as the clock had been wrong.
    expect(p.status().preferred).toBe(1);
    fast.state.down = true; expect(await read()).toBeGreaterThanOrEqual(Math.floor(10_000 + time.seconds * rate));
  }, 30_000);
  it.each([
    ["has stopped", () => 10_000, true],
    ["says it is behind", moving(2), false],
    ["gives no usable answer", () => NaN, true],
  ])("keeps a good endpoint in service while the other one %s", async (_name, slot, healthy) => {
    const { time, node } = simulated();
    const good = await node(moving(4.6)), other = await node(slot, healthy), p = pool([good, other]);
    for (; time.seconds < 300; time.seconds += 5) expect((await p.connection.getAccountInfoAndContext(address)).context.slot).toBeGreaterThanOrEqual(Math.floor(10_000 + time.seconds * 4.6));
    expect(p.status()).toMatchObject({ preferred: 0, endpoints: [{ failures: 0 }, {}] });
    expect(other.calls.filter(c => c.method === "getSlot").length).toBeLessThan(30); // Two questions at most each time, never one per request.
  }, 30_000);

  it("tells callers that a list of signatures was too large, so that they can ask for less", async () => {
    const p = pool([await provider((r, res) => reply(res, r, Array.from({ length: r.params[1].limit }, () => ({ signature, slot: 1, err: null, memo: "m".repeat(100), blockTime: null }))))], { maxResponseBytes: 2048 });
    const list = (limit: number) => p.connection.getSignaturesForAddress(Keypair.generate().publicKey, { limit });
    await expect(list(100)).rejects.toSatisfy(isOversized); expect(await list(5)).toHaveLength(5);
    expect([new RpcPoolError("unavailable"), new Error("RPC pool oversized"), undefined].some(isOversized)).toBe(false);
  });

  describe("with a longer limit for transactions", () => {
    const late = (ms: number) => (r: Call, res: ServerResponse) => { setTimeout(() => reply(res, r, r.method === "getTransaction" ? null : { context: { slot: 20 }, value: null }), ms); };
    const address = Keypair.generate().publicKey, timed = async (work: Promise<unknown>) => { const from = performance.now(); const result = await work.then(() => "answered", () => "failed"); return { result, ms: performance.now() - from }; };
    it("waits for a transaction that loads slowly, and for nothing else", async () => {
      const usual = pool([await provider(late(500))]), patient = pool([await provider(late(500))], { transactionTimeoutMs: 1200 });
      expect((await timed(usual.connection.getTransaction(signature))).result).toBe("failed"); expect((await timed(patient.connection.getTransaction(signature))).result).toBe("answered");
      const account = await timed(patient.connection.getAccountInfoAndContext(address)); expect(account.result).toBe("failed"); expect(account.ms).toBeLessThan(500);
    });
    it("gives each of two endpoints the whole time and holds it against neither", async () => {
      const first = await provider(() => {}), second = await provider(late(500)), p = pool([first, second], { transactionTimeoutMs: 700, requestTimeoutMs: 1000 });
      const read = await timed(p.connection.getTransaction(signature)); expect(read.result).toBe("answered"); expect(read.ms).toBeGreaterThan(1100);
      expect(p.status().endpoints).toMatchObject([{ failures: 0, state: "available" }, { failures: 0, state: "available" }]);
    });
    it("keeps the usual limit for the chain check and for the slot that another endpoint is asked for", async () => {
      const mute = createServer(() => {}); mute.listen(0, "127.0.0.1"); await once(mute, "listening"); cleanups.push(() => { mute.closeAllConnections(); mute.close(); });
      const url = `http://127.0.0.1:${(mute.address() as { port: number }).port}`, dead = pool([{ url }], { transactionTimeoutMs: 5000 });
      expect((await timed(dead.connection.getTransaction(signature))).ms).toBeLessThan(1000); expect(dead.status().endpoints[0]).toMatchObject({ failures: 1, state: "cooldown" });
      const silent = await provider(() => {}), p = pool([await provider(late(0)), silent], { transactionTimeoutMs: 5000 });
      const read = await timed(p.connection.getAccountInfoAndContext(address)); expect(read.result).toBe("answered"); expect(read.ms).toBeLessThan(1000); expect(silent.calls.map(call => call.method)).toContain("getSlot");
    });
    it("refuses a limit shorter than the usual one or too long to stop in time", () => {
      for (const transactionTimeoutMs of [249, 12_001, 0.5]) expect(() => pool([{ url: "http://127.0.0.1:1" }], { transactionTimeoutMs })).toThrow();
    });
  });

  it("runs work that needs one provider on one endpoint at a time", async () => {
    const named = (slot: number) => provider((r, res) => r.method === "getBlockHeight" && slot === 21 ? res.destroy() : reply(res, r, r.method === "getSlot" ? slot : slot * 10));
    const p = pool([await named(21), await named(22), await named(23)]);
    const seen: (number | undefined)[][] = [];
    const both = async () => { const at = await p.connection.getSlot(); seen.push([at]); const height = await p.connection.getBlockHeight(); seen.push([at, height]); return at === 23 ? height : undefined; };
    expect(await onOneEndpoint(p.connection, both)).toBe(230); // The first cannot finish, the second has no result.
    expect(seen).toEqual([[21], [22], [22, 220], [23], [23, 230]]);
    expect(await onOneEndpoint(p.connection, async () => undefined)).toBeUndefined();
    expect(p.status().preferred).toBe(0); // Ordinary calls keep their endpoint and their failover.
    expect(await p.connection.getBlockHeight()).toBe(220);
    p.close(); let ran = 0; expect(await onOneEndpoint(p.connection, async () => ++ran)).toBeUndefined(); expect(ran).toBe(0);
    const plain = new Connection("http://127.0.0.1:1"); expect(await onOneEndpoint(plain, async () => 7)).toBe(7);
  });

  it("retries identical signed bytes after an accepted send loses its acknowledgment", async () => {
    const bad = await provider((_r, res) => res.destroy());
    const good = await provider((r, res) => reply(res, r, signature));
    const p = pool([bad, good]);
    const raw = signedPacket();
    expect(await p.connection.sendRawTransaction(raw, { maxRetries: 0, minContextSlot: 9, preflightCommitment: "confirmed" })).toBe(signature);
    const sent = [bad, good].map(v => v.calls.find(r => r.method === "sendTransaction")!);
    expect(sent[0]).toEqual(sent[1]);
    expect(sent[0]!.params[0]).toBe(raw.toString("base64"));
    expect(sent[0]!.params[1].minContextSlot).toBe(9);
  });

  it("returns semantic RPC rejection once, without untrusted text or replay amplification", async () => {
    const bad = await provider((r, res) => res.end(JSON.stringify({ jsonrpc: "2.0", id: r.id,
      error: { code: -32602, message: "PRIVATE_TEST_VALUE", data: { logs: ["PRIVATE_TEST_VALUE"] } } })));
    const good = await provider((r, res) => reply(res, r, 12));
    const p = pool([bad, good]);
    await expect(p.connection.getSlot()).rejects.toThrow("RPC request rejected");
    expect(good.calls).toHaveLength(0);
  });

  it("refuses stale authority context, separates processed status from confirmed/finalized floors", async () => {
    let stale = false;
    const first = await provider((r, res) => reply(res, r, r.method === "getSlot" ? (stale ? 19 : 20) :
      r.method === "getSignatureStatuses" ? { context: { slot: 50 }, value: [null] } : { context: { slot: 19 }, value: null }));
    const second = await provider((r, res) => reply(res, r, r.method === "getSlot" ?
      (r.params[0].commitment === "finalized" ? 18 : 22) : { context: { slot: 22 }, value: null }));
    const p = pool([first, second]);
    expect(await p.connection.getSlot("confirmed")).toBe(20);
    await p.connection.getSignatureStatuses([signature]);
    stale = true;
    const result = await p.connection.getAccountInfoAndContext(Keypair.generate().publicKey, { commitment: "confirmed", minContextSlot: 21 });
    expect(result.context.slot).toBe(22);
    expect(await p.connection.getSlot("finalized")).toBe(18);
    expect(p.status().floors).toEqual({ processed: 50, confirmed: 22, finalized: 18 });
    expect(p.status().endpoints[0]?.reason).toBe("stale");
  });

  it("confirms via HTTP fallback with signature history and no WebSocket", async () => {
    const bad = await provider((_r, res) => { res.writeHead(503); res.end(); });
    const good = await provider((r, res) => reply(res, r, { context: { slot: 20 }, value: [
      { slot: 19, confirmations: 1, err: null, confirmationStatus: "confirmed" }] }));
    const p = pool([bad, good]);
    const result = await p.connection.confirmTransaction({ signature, blockhash: genesisHash, lastValidBlockHeight: 100 }, "confirmed");
    expect(result.value.err).toBeNull();
    expect(good.calls.find(c => c.method === "getSignatureStatuses")?.params[1]).toEqual({ searchTransactionHistory: true });
    expect(() => p.connection.onSlotChange(() => {})).toThrow("unsupported");
  });

  it("cancels a hanging confirmation and closes outstanding requests", async () => {
    const bad = await provider(() => {});
    const p = pool([bad], { endpointTimeoutMs: 1000, requestTimeoutMs: 1200 });
    const abort = new AbortController();
    const pending = p.connection.confirmTransaction({ signature, blockhash: genesisHash, lastValidBlockHeight: 100, abortSignal: abort.signal });
    setTimeout(() => abort.abort(), 30);
    await expect(pending).rejects.toThrow("aborted");
    expect(p.status().active).toBe(0);
    expect(p.status().endpoints[0]?.failures).toBe(0);
    const outstanding = p.connection.getSlot(); p.close();
    await expect(outstanding).rejects.toThrow("closed");
    await expect(p.connection.getSlot()).rejects.toThrow("closed");
  });

  it("keeps uncertainty bounded when all providers are unavailable", async () => {
    const first = await provider((_r, res) => res.destroy());
    const second = await provider((_r, res) => { res.writeHead(502); res.end(); });
    const p = pool([first, second], { confirmationTimeoutMs: 100 });
    await expect(p.connection.sendRawTransaction(signedPacket())).rejects.toThrow("RPC pool unavailable");
    await expect(p.connection.confirmTransaction({ signature, blockhash: genesisHash, lastValidBlockHeight: 100 })).rejects.toThrow("aborted");
    expect(p.status().active).toBe(0);
    expect([first, second].map(p => p.calls.filter(r => r.method === "sendTransaction").length)).toEqual([1, 1]);
  });

  it("waits for the requested commitment and returns a confirmed chain failure as a failure", async () => {
    let checks = 0;
    const good = await provider((r, res) => reply(res, r, r.method === "getSlot" ? 20 : { context: { slot: 20 }, value: [
      { slot: 19, confirmations: ++checks === 1 ? 0 : 1, err: { InstructionError: [0, { Custom: 1 }] },
        confirmationStatus: checks === 1 ? "processed" : "confirmed" }] }));
    const p = pool([good]);
    const result = await p.connection.confirmTransaction(signature, "confirmed");
    expect(checks).toBe(2);
    expect(result.value.err).toEqual({ InstructionError: [0, { Custom: 1 }] });
  });

  it("never calls the network for unsupported writes or unsafe endpoint configurations", async () => {
    const good = await provider((r, res) => reply(res, r, 1));
    const p = pool([good]);
    await expect(p.connection.requestAirdrop(Keypair.generate().publicKey, 1)).rejects.toThrow("unsupported");
    await expect(p.connection.confirmTransaction({ signature, minContextSlot: 1, nonceAccountPubkey: Keypair.generate().publicKey, nonceValue: genesisHash })).rejects.toThrow("unsupported");
    expect(good.calls).toHaveLength(0);
    for (const url of ["http://example.com", "https://user:secret@example.com", "https://example.com/#secret"]) {
      expect(() => pool([{ url }])).toThrow("HTTPS");
    }
  });
});
