/**
 * A loopback JSON-RPC server with a real cluster's slot rules: the confirmed head trails the
 * processed one, the finalized head trails both, and a request whose `minContextSlot` its
 * commitment has not reached is refused with -32016. Sent transactions land one slot later.
 */
import { createServer } from "node:http";
import { once } from "node:events";
import bs58 from "bs58";

type Level = "processed" | "confirmed" | "finalized";
export interface ClusterOptions { genesisHash: string; confirmedLagMs: number; latencyMs: number; slotMs?: number }
export async function startCluster(options: ClusterOptions) {
  const started = Date.now(), slotMs = options.slotMs ?? 200;
  const sent: { signature: string; rawBase64: string }[] = [], landed = new Map<string, number>();
  let refused = 0;
  const head = (level: Level) => {
    const elapsed = 1_000_000 + Date.now() - started;
    return Math.floor((elapsed - (level === "processed" ? 0 : options.confirmedLagMs)) / slotMs) - (level === "finalized" ? 32 : 0);
  };
  const server = createServer(async (request, response) => {
    let body = ""; for await (const chunk of request) body += chunk;
    const call = JSON.parse(body) as { id: unknown; method: string; params?: any[] };
    await new Promise(resolve => setTimeout(resolve, options.latencyMs));
    const reply = (value: object) => response.end(JSON.stringify({ jsonrpc: "2.0", id: call.id, ...value }));
    const config = [...(call.params ?? [])].reverse().find(value => value && typeof value === "object" && !Array.isArray(value)) ?? {};
    const slot = head(config.commitment ?? config.preflightCommitment ?? "finalized"), context = { slot };
    if (config.minContextSlot > slot) { refused++; return reply({ error: { code: -32016, message: "Minimum context slot has not been reached" } }); }
    switch (call.method) {
      case "getGenesisHash": return reply({ result: options.genesisHash });
      case "getBlockHeight": return reply({ result: slot - 100 });
      case "getBalance": return reply({ result: { context, value: 10_000_000_000 } });
      case "simulateTransaction": return reply({ result: { context, value: { err: null, logs: [], accounts: null, unitsConsumed: 1, returnData: null } } });
      case "sendTransaction": {
        const rawBase64 = call.params![0] as string, signature = bs58.encode(Buffer.from(rawBase64, "base64").subarray(1, 65));
        sent.push({ signature, rawBase64 });
        if (!landed.has(signature)) landed.set(signature, head("processed") + 1);
        return reply({ result: signature });
      }
      case "getSignatureStatuses": return reply({ result: { context: { slot: head("processed") }, value: (call.params![0] as string[]).map(signature => {
        const at = landed.get(signature); if (at === undefined || at > head("processed")) return null;
        const status = at <= head("finalized") ? "finalized" : at <= head("confirmed") ? "confirmed" : "processed";
        return { slot: at, confirmations: status === "finalized" ? null : 1, err: null, confirmationStatus: status };
      }) } });
      default: return reply({ error: { code: -32601, message: "unsupported by this fixture" } });
    }
  });
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  const address = server.address(); if (!address || typeof address === "string") throw new Error("fixture port unavailable");
  return { url: `http://127.0.0.1:${address.port}`, sent, head, refused: () => refused,
    close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); }) };
}
