import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { createHash, createPrivateKey, randomBytes, sign } from "node:crypto";
import { request, type ClientRequest } from "node:http";
import { RelayerJournal, type RelayerLimits } from "../src/journal.js";
import { once } from "node:events";
import { describe, expect, it, vi } from "vitest";
import { Connection, Keypair, PublicKey, SystemProgram, Transaction, type VersionedTransaction } from "@solana/web3.js";
import bs58 from "bs58";
import { POCKET_ACCOUNT_SIZE, POCKET, CENSUS, REGISTRY, TOKEN, ataAddress, censusConfigPda, encodePocketAccount, pocketPda } from "@ghostlink/service-kit";
import { conservativePolicy } from "@ghostlink/common";
import { readFileSync, readdirSync } from "node:fs";
import { buildServer, relayerErrorCode, type RelayerDeps } from "../src/server.js";

/** The policies below need price feeds to be able to trade. */
const FEEDS = [1, 2].map(b => ({ mint: new Uint8Array(32).fill(b), feedId: new Uint8Array(32).fill(b + 2), decimals: 6 }));

const payer = Keypair.generate();
const genesisHash = Keypair.generate().publicKey.toBase58();
/** The census config account: discriminator, fee u64, bump. */
function censusConfig(fee: bigint) {
  const data = Buffer.alloc(17);
  createHash("sha256").update("account:Config").digest().copy(data, 0, 0, 8);
  data.writeBigUInt64LE(fee, 8);
  return { owner: CENSUS, data, executable: false, lamports: 1_000_000 };
}
function rpc(balance = 1_000_000_000, initialSnapshotFee = 0n) {
  let slot = 48, simulationError: unknown = null, snapshotFee = initialSnapshotFee;
  const accepted = new Set<string>();
  return {
    failSimulation: (error: unknown) => { simulationError = error; },
    setSnapshotFee: (fee: bigint) => { snapshotFee = fee; },
    getBalanceAndContext: vi.fn(async () => ({ context: { slot: ++slot }, value: balance })),
    getGenesisHash: vi.fn(async () => genesisHash),
    getBlockHeight: vi.fn(async () => 50),
    getSignatureStatuses: vi.fn(async (ids: string[]) => ({ context: { slot }, value: ids.map(id => accepted.has(id) ? { slot, confirmationStatus: "confirmed", err: null } : null) })),
    getAccountInfo: vi.fn(async (address: PublicKey): Promise<unknown> => address.equals(censusConfigPda()) ? censusConfig(snapshotFee)
      : { owner: SystemProgram.programId, data: Buffer.alloc(0), executable: false }),
    getLatestBlockhashAndContext: vi.fn(async () => ({ context: { slot }, value: { blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 100 } })),
    getFeeForMessage: vi.fn(async () => ({ context: { slot }, value: 10_000 })),
    getMinimumBalanceForRentExemption: vi.fn(async () => 30_000_000),
    simulateTransaction: vi.fn(async (_tx: VersionedTransaction, _config?: Record<string, unknown>) =>
      ({ context: { slot }, value: { err: simulationError, logs: ["SYNTHETIC_PROVIDER_LOG"], unitsConsumed: 1000 } })),
    sendRawTransaction: vi.fn(async (bytes: Uint8Array) => { const signature = bs58.encode(Transaction.from(bytes).signature!); accepted.add(signature); return signature; }),
    confirmTransaction: vi.fn(async () => ({ value: { err: null } })),
  };
}
async function withServer(deps: Partial<RelayerDeps> & { dailyBudgetLamports?: bigint; limits?: RelayerLimits }, run: (base: string, server: ReturnType<typeof buildServer>, journalPath: string) => Promise<void>) {
  const dir = mkdtempSync(join(tmpdir(), "relayer-http-"));
  const journal = new RelayerJournal(join(dir, "journal.db"), randomBytes(32), { genesisHash, payer: payer.publicKey.toBase58(), pocket: POCKET.toBase58(), registry: REGISTRY.toBase58(), census: CENSUS.toBase58() }, deps.dailyBudgetLamports,
    undefined, undefined, undefined, undefined, deps.limits);
  const server = buildServer({ connection: rpc() as unknown as Connection, payer, journal, ...deps });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  await server.operations.refresh(); await server.operations.refresh();
  const address = server.address() as { port: number };
  try { await run(`http://127.0.0.1:${address.port}`, server, join(dir, "journal.db")); }
  finally { server.drain(); await server.operations.refresh(); server.closeAllConnections(); await new Promise<void>(resolve => server.close(() => resolve())); journal.close(); rmSync(dir, { recursive: true, force: true }); }
}
async function spent(base: string, server: ReturnType<typeof buildServer>) {
  await server.operations.refresh();
  return (await (await fetch(`${base}/health`)).json() as { spentLamports24h: string }).spentLamports24h;
}
function post(base: string, path: string, body: unknown) {
  return fetch(`${base}/${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
}
const snapshot = () => ({ requestIdHex: randomBytes(32).toString("hex"), wallet: Keypair.generate().publicKey.toBase58(), holding: payer.publicKey.toBase58() });
const opening = () => ({
  appIdHex: "01".repeat(32), domainHashHex: "02".repeat(32), sessionKind: 0,
  proofAHex: "00".repeat(64), proofBHex: "00".repeat(128), proofCHex: "00".repeat(64),
  registryRootHex: "00".repeat(32), censusRootHex: "00".repeat(32),
  mint: payer.publicKey.toBase58(), threshold: "0", minSlot: "0", claimHoldings: false,
  sessionKeyHex: "03".repeat(33), sessionExpirySlot: "100", home: payer.publicKey.toBase58(),
  policy: { dailyCapUsdE6: "100", bigActionThresholdUsdE6: "10", noOracleCapUsdE6: "0", sessionMaxSlots: "100", maxPriceAgeSecs: 90,
    maxSlippageBps: 0, allowedOutMints: [], oracleFeeds: [] },
});

const ownerAction = (action: string, extra: object = {}) => ({ action, pocket: Keypair.generate().publicKey.toBase58(), requestIdHex: randomBytes(32).toString("hex"),
  proofAHex: "00".repeat(64), proofBHex: "00".repeat(128), proofCHex: "00".repeat(64), registryRootHex: "00".repeat(32), validUntil: "1800001800", ...extra });

/** A pocket, and token accounts it owns, for the reads a sweep makes. */
function sweepable(connection: ReturnType<typeof rpc>) {
  const home = Keypair.generate().publicKey, appId = randomBytes(32), pocket = pocketPda(appId), accounts = new Map<string, unknown>();
  const account = (owner: PublicKey, data: Buffer) => ({ owner, data, executable: false, lamports: 2_039_280 });
  accounts.set(pocket.toBase58(), account(POCKET, encodePocketAccount({ appId, home, policy: conservativePolicy({ oracleFeeds: FEEDS }), bump: 255 })));
  const token = (owner: PublicKey, mint: PublicKey, amount: bigint) => {
    const data = Buffer.alloc(165); mint.toBuffer().copy(data); owner.toBuffer().copy(data, 32); data.writeBigUInt64LE(amount, 64); data[108] = 1;
    return account(TOKEN, data);
  };
  const read = (address: PublicKey) => accounts.get(address.toBase58()) ?? null, context = async () => (await connection.getLatestBlockhashAndContext()).context;
  Object.assign(connection, { getSlot: async () => (await context()).slot,
    getAccountInfoAndContext: async (address: PublicKey) => ({ context: await context(), value: read(address) }),
    getMultipleAccountsInfoAndContext: async (addresses: PublicKey[]) => ({ context: await context(), value: addresses.map(read) }) });
  connection.getMinimumBalanceForRentExemption.mockResolvedValue(2_039_280);
  let validUntil = 1_800_001_800; // Every sweep below has its own owner proof.
  return { home, close: ({ source }: { source: string }) => accounts.delete(source), sweep: (tokenPairs: object[]) => ownerAction("sweep", { pocket: pocket.toBase58(), home: home.toBase58(), tokenPairs, validUntil: String(validUntil++) }),
    source: (amount = 1n, mint = Keypair.generate().publicKey, homeAccount = false) => {
      const address = Keypair.generate().publicKey; accounts.set(address.toBase58(), token(pocket, mint, amount));
      if (homeAccount) accounts.set(ataAddress(home, mint).toBase58(), token(home, mint, 0n));
      return { source: address.toBase58() };
    } };
}

describe("relayer fee and creation boundary", () => {
  it("reports unhealthy once its journal cannot be used", async () => {
    await withServer({}, async (base, server, path) => {
      const health = async () => { const r = await fetch(`${base}/health`); return [r.status, (await r.json() as { ok: boolean }).ok]; };
      expect(await health()).toEqual([200, true]);
      const other = new DatabaseSync(path); // SQLite abandons the transaction by itself, as it does on a full or failing disk.
      try { other.exec("CREATE TRIGGER fault BEFORE UPDATE ON metadata BEGIN SELECT RAISE(ROLLBACK, 'disk'); END"); await server.operations.refresh(); }
      finally { other.close(); }
      expect((await fetch(`${base}/ready`)).status).toBe(503); expect(await health()).toEqual([503, false]);
    });
  });
  it("stays reachable while one client holds unfinished requests open", async () => {
    await withServer({ trustProxy: true }, async (base, server) => {
      const open: ClientRequest[] = [];
      for (let i = 0; i < 70; i++) {
        const req = request(`${base}/open-session`, { method: "POST", agent: false, headers: { "content-length": "100", "x-forwarded-for": "203.0.113.1" } });
        req.on("error", () => {}).on("response", response => response.resume()); req.write("{"); open.push(req);
      }
      try {
        await new Promise(resolve => setTimeout(resolve, 200)); await server.operations.refresh();
        for (const path of ["health", "ready"]) expect((await fetch(`${base}/${path}`)).status, path).toBe(200);
        const other = await fetch(`${base}/snapshot`, { method: "POST", headers: { "content-type": "application/json", "x-forwarded-for": "203.0.113.2" }, body: JSON.stringify(snapshot()) });
        expect(other.status).toBe(200);
      } finally { for (const req of open) req.destroy(); }
    });
  });
  it("charges a wallet's or holding's quota only for requests that go ahead, and one address per IPv6 /64", async () => {
    const connection = Object.assign(rpc(), { getBalance: vi.fn(async () => 1_000_000_000) });
    await withServer({ connection: connection as unknown as Connection, trustProxy: true }, async base => {
      let client = 0; // Each request from its own address, so only the wallet and holding quotas can refuse it.
      const attempt = async (path: string, body: object, from = `198.51.100.${++client}`) => {
        const r = await fetch(`${base}/${path}`, { method: "POST", headers: { "content-type": "application/json", "x-forwarded-for": from }, body: JSON.stringify(body) });
        return [r.status, (await r.json() as { code?: string }).code];
      };
      const wallet = Keypair.generate(), key = createPrivateKey({ format: "der", type: "pkcs8", key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), wallet.secretKey.subarray(0, 32)]) });
      const registration = (message = randomBytes(80), signature = sign(null, message, key)) => ({ walletPubkey: wallet.publicKey.toBase58(),
        messageHex: message.toString("hex"), signatureHex: signature.toString("hex"), commitmentHex: "01".repeat(32) });
      for (let i = 0; i < 5; i++) expect(await attempt("register", registration(undefined, randomBytes(64)))).toEqual([400, "bad_request"]);
      expect(connection.getBalance).not.toHaveBeenCalled(); // A bad signature costs no provider request either.
      const held = snapshot(), again = () => ({ ...held, requestIdHex: randomBytes(32).toString("hex") });
      connection.failSimulation({ InstructionError: [1, "Custom"] });
      for (let i = 0; i < 5; i++) { // Real signatures can be replayed by anyone who has seen them; they fail simulation.
        expect(await attempt("register", registration())).toEqual([422, "simulation_failed"]);
        expect(await attempt("snapshot", again())).toEqual([422, "simulation_failed"]);
      }
      connection.failSimulation(null);
      for (let i = 0; i < 3; i++) expect(await attempt("register", registration())).toEqual([200, undefined]);
      expect(await attempt("register", registration())).toEqual([429, "rate_limited"]);
      expect(await attempt("snapshot", held)).toEqual([200, undefined]);
      expect(await attempt("snapshot", again())).toEqual([429, "snapshot_cooldown"]);
      const answers = await Promise.all(Array.from({ length: 31 }, (_, i) => attempt("snapshot", {}, `2001:db8:1:2::${(i + 1).toString(16)}`)));
      expect(answers.filter(([status]) => status === 429)).toHaveLength(1);
      expect(await attempt("snapshot", {}, "2001:db8:1:3::1")).toEqual([400, "bad_request"]);
    });
  });
  it("reserves money once for several openings of one new pocket", async () => {
    const connection = rpc();
    connection.sendRawTransaction.mockRejectedValue(new Error("reply lost"));
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const attempt = async (path: string, body: object) => { const r = await post(base, path, body); return [r.status, (await r.json() as { code?: string }).code]; };
      const again = (body: object) => ({ ...body, requestIdHex: randomBytes(32).toString("hex") });
      const first = again(opening());
      expect(await attempt("open-session", first)).toEqual([202, undefined]);
      // The same proof under another ID, and a different proof for the same pocket.
      for (const body of [opening(), { ...opening(), proofAHex: "05".repeat(64) }]) expect(await attempt("open-session", again(body))).toEqual([409, "duplicate_request"]);
      expect(await attempt("open-session", first)).toEqual([202, undefined]); // The original ID still answers.
      expect(await spent(base, server)).toBe("30010000");
      expect(await attempt("open-session", again({ ...opening(), appIdHex: "04".repeat(32) }))).toEqual([202, undefined]); // Another pocket is other work.
      const revoke = ownerAction("revoke");
      expect(await attempt("owner-action", revoke)).toEqual([202, undefined]);
      expect(await attempt("owner-action", again(revoke))).toEqual([409, "duplicate_request"]);
      expect(await spent(base, server)).toBe("60030000");
    });
  });
  it("pays for one owner action per pocket and kind at a time, however the request is written or proved", async () => {
    const connection = rpc(), w = sweepable(connection);
    connection.sendRawTransaction.mockRejectedValue(new Error("reply lost"));
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const attempt = async (body: object) => { const r = await post(base, "owner-action", body); return [r.status, (await r.json() as { code?: string }).code]; };
      const source = w.source(), first = w.sweep([source]), { pocket } = first;
      expect(await attempt(first)).toEqual([202, undefined]);
      const charged = await spent(base, server);
      // Another ID, proof, set of accounts or unused field is still a sweep of the same pocket.
      for (const extra of [{}, { proofAHex: "05".repeat(64) }, { tokenPairs: [w.source()] }, { tokenPairs: [] }, { note: "again" }]) {
        expect(await attempt({ ...w.sweep([source]), ...extra }), JSON.stringify(extra)).toEqual([409, "duplicate_request"]);
      }
      expect(await spent(base, server)).toBe(charged);
      for (const action of ["revoke", "cancel"]) { // An open sweep, whoever sent it, never holds these up.
        expect(await attempt(ownerAction(action, { pocket })), action).toEqual([202, undefined]);
        expect(await attempt(ownerAction(action, { pocket, proofCHex: "05".repeat(64) })), action).toEqual([409, "duplicate_request"]);
      }
      expect(await attempt(ownerAction("revoke"))).toEqual([202, undefined]); // Another pocket is other work.
    });
  });
  it("counts nothing against a pocket for requests whose proof the program refuses", async () => {
    const connection = rpc(), w = sweepable(connection);
    await withServer({ connection: connection as unknown as Connection, limits: { dailyRepeats: 1 } }, async (base, server) => {
      const { pocket } = w.sweep([]), attempt = async (body: object) => { const r = await post(base, "owner-action", body); return [r.status, (await r.json() as { code?: string }).code]; };
      connection.failSimulation({ InstructionError: [1, "Custom"] });
      for (let i = 0; i < 4; i++) {
        for (const body of [ownerAction("revoke", { pocket }), ownerAction("cancel", { pocket }), w.sweep([w.source()])]) expect(await attempt(body)).toEqual([422, "simulation_failed"]);
      }
      expect(await spent(base, server)).toBe("0"); connection.failSimulation(null);
      for (const body of [ownerAction("revoke", { pocket }), ownerAction("cancel", { pocket }), w.sweep([w.source()])]) expect(await attempt(body)).toEqual([200, undefined]);
    });
  });
  it("keeps revoke and cancel available to a pocket whose sweeps have used up their day", async () => {
    const connection = rpc(), w = sweepable(connection);
    await withServer({ connection: connection as unknown as Connection, limits: { dailyRepeats: 3, pocketSweepRent: 2_100_000n } }, async base => {
      const { pocket } = w.sweep([]), attempt = async (body: object) => { const r = await post(base, "owner-action", body); return [r.status, (await r.json() as { code?: string }).code]; };
      expect(await attempt(w.sweep([w.source()]))).toEqual([200, undefined]);
      expect(await attempt(w.sweep([w.source()]))).toEqual([429, "rate_limited"]); // No rent left for a second new home account.
      const source = w.source(1n, undefined, true); // Its home account exists, so each sweep with a new proof costs only the fee.
      for (let i = 0; i < 2; i++) expect(await attempt(w.sweep([source]))).toEqual([200, undefined]);
      expect(await attempt(w.sweep([source]))).toEqual([429, "rate_limited"]);
      for (const action of ["revoke", "cancel"]) expect(await attempt(ownerAction(action, { pocket })), action).toEqual([200, undefined]);
      expect(await (await fetch(`${base}/health`)).json()).toMatchObject({ pocketSweepRentLamports: "2100000", pocketActionsPerDay: 3, snapshotsPerDay: 2000 });
    });
  });
  it("builds a repeated action on a context that includes the last one that landed", async () => {
    const connection = rpc(), w = sweepable(connection);
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      expect((await post(base, "owner-action", w.sweep([w.source()]))).status).toBe(200);
      const { slot } = await (await post(base, "owner-action", ownerAction("revoke"))).json() as { slot: number };
      expect(slot).toBeGreaterThan(server.operations.minimumSlot);
      connection.getLatestBlockhashAndContext.mockClear();
      expect((await post(base, "owner-action", w.sweep([w.source()]))).status).toBe(200);
      const floors = (connection.getLatestBlockhashAndContext.mock.calls as unknown as [{ minContextSlot?: number }?][]).map(([config]) => config?.minContextSlot ?? 0);
      expect(Math.max(...floors)).toBeGreaterThan(server.operations.minimumSlot);
    });
  });
  it("gives snapshots their own daily total", async () => {
    await withServer({ limits: { dailySnapshots: 2 } }, async base => {
      for (let i = 0; i < 2; i++) expect((await post(base, "snapshot", snapshot())).status).toBe(200);
      const refused = await post(base, "snapshot", snapshot());
      expect([refused.status, (await refused.json() as { code?: string }).code]).toEqual([503, "budget_exhausted"]);
      expect((await post(base, "open-session", opening())).status).toBe(200);
    });
  });
  it("refuses more sweep pairs than one transaction holds and names the real maximum", async () => {
    const connection = rpc(), w = sweepable(connection);
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const attempt = async (pairs: object[]) => { const r = await post(base, "owner-action", w.sweep(pairs)); return { status: r.status, ...(await r.json() as { code?: string; error?: string }) }; };
      const many = Array.from({ length: 6 }, () => w.source()); // Every pair needs its own new home account.
      const refused = await attempt(many);
      expect(refused).toMatchObject({ status: 400, code: "bad_request", error: expect.stringMatching(/^only the first \d+ of 6 token pairs fit/) });
      const maximum = Number(/first (\d+)/.exec(refused.error ?? "")![1]);
      expect(await spent(base, server)).toBe("0"); expect(connection.sendRawTransaction).not.toHaveBeenCalled();
      expect((await attempt(many.slice(0, maximum + 1))).status).toBe(400);
      expect((await attempt(many.slice(0, maximum))).status).toBe(200);
      const sent = connection.sendRawTransaction.mock.calls[0]![0] as Uint8Array;
      expect(sent.length).toBeLessThanOrEqual(1232);
      // More pairs fit when the home accounts already exist, so the maximum is worked out per request.
      const ready = Array.from({ length: 6 }, () => w.source(1n, undefined, true));
      expect((await attempt(ready)).status).toBe(200);
      const mint = Keypair.generate().publicKey, shared = Array.from({ length: 16 }, () => w.source(1n, mint, true));
      expect(await attempt(shared)).toMatchObject({ status: 400, error: "at most 15 token pairs per sweep" });
      expect((await attempt(shared.slice(1))).status).toBe(200);
    });
  });
  it("sweeps what it can and marks the rest, without a home account for it", async () => {
    const connection = rpc(), w = sweepable(connection);
    await withServer({ connection: connection as unknown as Connection }, async base => {
      const mint = Keypair.generate().publicKey, good = w.source(5n, mint), gone = { source: Keypair.generate().publicKey.toBase58() }, empty = w.source(0n);
      const body = w.sweep([gone, good, empty]), response = await post(base, "owner-action", body), receipt = await response.json() as { requestIdHex: string; tokenPairs: unknown[] };
      expect(response.status, JSON.stringify(receipt)).toBe(200);
      expect(receipt.tokenPairs).toEqual([{ ...gone, skipped: "closed" }, { ...good, mint: mint.toBase58(), destination: ataAddress(w.home, mint).toBase58() },
        { ...empty, mint: expect.any(String), skipped: "empty" }]);
      const { instructions } = Transaction.from(connection.sendRawTransaction.mock.calls[0]![0] as Uint8Array);
      expect(instructions).toHaveLength(3); // Compute budget, one home account, the sweep.
      expect(instructions[2]!.keys.slice(6).map(k => k.pubkey.toBase58())).toEqual([good.source, ataAddress(w.home, mint).toBase58()]);
      // An owner proof is only good until a time, and the instruction carries it.
      expect(instructions[2]!.data.readBigInt64LE(8 + 1 + 288)).toBe(1_800_001_800n);
      expect((await (await fetch(`${base}/submissions/${receipt.requestIdHex}`)).json() as { tokenPairs: unknown[] }).tokenPairs).toEqual(receipt.tokenPairs);
      // After a lost reply the swept account is gone. The same request still says where its tokens went,
      // which is how a client tells it from an address that never held anything.
      w.close(good);
      expect((await (await post(base, "owner-action", body)).json() as { tokenPairs: unknown[] }).tokenPairs).toEqual(receipt.tokenPairs);
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(1);
      for (const validUntil of [undefined, 1_800_001_800, "-1", "1.5", String(1n << 63n)]) {
        expect((await post(base, "owner-action", { ...w.sweep([good]), validUntil })).status, String(validUntil)).toBe(400);
      }
    });
  });
  it("recognizes a sweep proof it has already served and pays only for accounts that are new", async () => {
    const connection = rpc(), w = sweepable(connection);
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const a = w.source(1n, undefined, true), b = w.source(1n, undefined, true), first = w.sweep([a]);
      const again = (tokenPairs: object[], extra: object = {}) => ({ ...first, requestIdHex: randomBytes(32).toString("hex"), tokenPairs, ...extra });
      const attempt = async (body: object) => { const r = await post(base, "owner-action", body); return [r.status, (await r.json() as { code?: string }).code]; };
      expect(await attempt(first)).toEqual([200, undefined]);
      expect(await spent(base, server)).toBe("10000");
      expect(await attempt(first)).toEqual([200, undefined]); // Its own ID: the saved receipt.
      expect(await attempt(again([a]))).toEqual([409, "already_served"]);
      expect(await attempt(again([]))).toEqual([409, "already_served"]);
      expect(await attempt(again([{ ...a, mint: undefined, destination: undefined }, { source: Keypair.generate().publicKey.toBase58() }]))).toEqual([409, "already_served"]);
      // The same permission in other proof bytes is still the same permission.
      expect(await attempt(again([a], { proofAHex: "05".repeat(64) }))).toEqual([409, "already_served"]);
      expect(await spent(base, server)).toBe("10000");
      expect(await attempt(again([a, b]))).toEqual([200, undefined]); // A second batch under one proof.
      expect(await attempt(again([a], { validUntil: "1800001860" }))).toEqual([200, undefined]); // A new proof.
      expect(await spent(base, server)).toBe("30000");
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(3);
    });
  });
  it("caps rent for new home accounts per day and leaves revoke and existing home accounts working", async () => {
    const connection = rpc(), w = sweepable(connection);
    await withServer({ connection: connection as unknown as Connection, dailyBudgetLamports: 100_000_000n,
      limits: { ownerReserve: 20_000_000n, sweepRentBudget: 5_000_000n } }, async (base) => {
      const attempt = async (pairs: object[]) => { const r = await post(base, "owner-action", w.sweep(pairs)); return [r.status, (await r.json() as { code?: string }).code]; };
      expect(await attempt([w.source(), w.source()])).toEqual([200, undefined]); // 4,078,560 lamports of rent.
      expect(await attempt([w.source()])).toEqual([503, "budget_exhausted"]);
      expect(await attempt([w.source(0n)])).toEqual([200, undefined]); // Empty: left out, so no rent.
      expect(await attempt([w.source(1n, undefined, true)])).toEqual([200, undefined]);
      expect((await post(base, "owner-action", ownerAction("revoke"))).status).toBe(200);
    });
  });
  it("still pays for revoke and cancel after new pockets have used everything they may use", async () => {
    const connection = rpc();
    // One pocket creation (rent plus fee) fits beside the reserve; nothing else does.
    await withServer({ connection: connection as unknown as Connection, dailyBudgetLamports: 70_010_000n, limits: { ownerReserve: 40_000_000n } }, async (base, server) => {
      expect((await post(base, "open-session", opening())).status).toBe(200);
      await server.operations.refresh();
      const ready = await fetch(`${base}/ready`);
      expect([ready.status, (await ready.json() as { ownerActionsOnly: boolean }).ownerActionsOnly]).toEqual([200, true]); // A proxy must keep routing owner actions here.
      for (const [path, body] of [["open-session", { ...opening(), appIdHex: "04".repeat(32) }], ["snapshot", snapshot()],
        ["owner-action", ownerAction("propose", { changeHex: "00".repeat(33) })]] as const) {
        const refused = await post(base, path, body);
        expect([refused.status, (await refused.json() as { code?: string }).code], path).toEqual([503, "budget_exhausted"]);
      }
      for (const action of ["revoke", "cancel"]) expect((await post(base, "owner-action", ownerAction(action))).status, action).toBe(200);
      expect(await spent(base, server)).toBe("30030000");
      const metrics = await (await fetch(`${base}/health`)).json() as { ownerReserveLamports: string };
      expect(metrics.ownerReserveLamports).toBe("40000000");
    });
  });
  it("checks actual quoted costs atomically even while cached readiness is still healthy", async () => {
    const connection = rpc(50_010_000);
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      expect(server.operations.snapshot().ready).toBe(true);
      const responses = await Promise.all([post(base, "snapshot", snapshot()), post(base, "snapshot", snapshot())]);
      expect(responses.map(r => r.status).sort()).toEqual([200, 503]);
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(1);
      await server.operations.refresh();
      expect(server.operations.snapshot().checks.feeReserve).toBe(true); // Exactly the floor remains; another fee still fails atomically.
      expect((await post(base, "snapshot", snapshot())).status).toBe(503);
    });
  });
  it("serves cached liveness and readiness without RPC probes or journal scans per HTTP poll", async () => {
    const connection = rpc();
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const calls = connection.getBalanceAndContext.mock.calls.length;
      const polls = await Promise.all(Array.from({ length: 20 }, (_, i) => fetch(`${base}/${i % 2 ? "health" : "ready"}`)));
      expect(polls.every(p => p.status === 200)).toBe(true);
      expect(connection.getBalanceAndContext).toHaveBeenCalledTimes(calls);
      expect((await fetch(`${base}/ready`)).headers.get("cache-control")).toBe("no-store");
    });
  });
  it("keeps original packet reconciliation available while new admission fails", async () => {
    const connection = rpc();
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const body = snapshot();
      const first = await (await post(base, "snapshot", body)).json() as { signature: string };
      connection.getBalanceAndContext.mockResolvedValue({ context: { slot: 100 }, value: 1 });
      await server.operations.refresh();
      expect((await fetch(`${base}/ready`)).status).toBe(503);
      expect((await post(base, "snapshot", snapshot())).status).toBe(503);
      expect((await post(base, "snapshot", body)).status).toBe(200);
      expect((await (await fetch(`${base}/submissions/${body.requestIdHex}`)).json() as { signature: string }).signature).toBe(first.signature);
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(1);
    });
  });
  it("refuses new paid work when the payer cannot fund the quoted cost and operational reserve", async () => {
    const connection = rpc(1);
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      expect(server.operations.snapshot().checks).toMatchObject({ chainProgress: true, feeReserve: false });
      expect((await post(base, "open-session", opening())).status).toBe(503);
      expect(connection.sendRawTransaction).not.toHaveBeenCalled();
    });
  });
  it("keeps one paid transaction when an opening is retried after a lost send reply", async () => {
    const connection = rpc();
    connection.sendRawTransaction.mockRejectedValue(new Error("accepted response lost"));
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const body = opening();
      await post(base, "open-session", body); await post(base, "open-session", body);
      expect(new Set(connection.sendRawTransaction.mock.calls.map(call => Buffer.from(call[0]).toString("base64"))).size).toBe(1);
    });
  });
  it("reserves current-layout quoted rent before funding pocket creation", async () => {
    const connection = rpc();
    await withServer({ connection: connection as unknown as Connection, dailyBudgetLamports: 20_000_000n }, async (base, server) => {
      expect((await post(base, "open-session", opening())).status).toBe(503);
      expect(connection.getMinimumBalanceForRentExemption).toHaveBeenCalledWith(POCKET_ACCOUNT_SIZE, "confirmed");
      expect(connection.sendRawTransaction).not.toHaveBeenCalled();
      expect(await spent(base, server)).toBe("0");
      connection.getMinimumBalanceForRentExemption.mockResolvedValueOnce(19_990_000);
      expect((await post(base, "open-session", opening())).status).toBe(200);
      expect(await spent(base, server)).toBe("20000000");
    });
  });

  it("never echoes provider broadcast/confirmation diagnostics and keeps uncertain sends charged", async () => {
    const marker = "SYNTHETIC_RELAYER_PROVIDER_SECRET";
    const connection = rpc();
    connection.sendRawTransaction.mockRejectedValueOnce(new Error(`provider ${marker}`));
    connection.sendRawTransaction.mockRejectedValue(new Error(`provider ${marker}`));
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      for (let i = 0; i < 3; i++) {
        const response = await post(base, "snapshot", snapshot());
        expect(response.status).toBe(202);
        const body = await response.text();
        expect(body).not.toContain(marker);
        const signature = bs58.encode(Transaction.from(connection.sendRawTransaction.mock.calls[i]![0]).signature!);
        expect(body).toContain(signature);
      }
      expect(await spent(base, server)).toBe("30000");
    });
  });

  it("does not confirm a provider-substituted transaction signature", async () => {
    const connection = rpc();
    const substituted = bs58.encode(new Uint8Array(64).fill(7));
    connection.sendRawTransaction.mockResolvedValueOnce(substituted);
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const response = await post(base, "snapshot", snapshot());
      expect(response.status).toBe(202);
      const body = await response.text();
      const expected = bs58.encode(Transaction.from(connection.sendRawTransaction.mock.calls[0]![0]).signature!);
      expect(body).toContain(expected);
      expect(body).not.toContain(substituted);
      expect(connection.confirmTransaction).not.toHaveBeenCalled();
      expect(await spent(base, server)).toBe("10000");
    });
  });

  it("does not let a prefunded system PDA bypass the partner allowlist", async () => {
    const connection = rpc();
    await withServer({ connection: connection as unknown as Connection, allowedDomainHashes: new Set() }, async (base, server) => {
      const response = await post(base, "open-session", { appIdHex: "01".repeat(32), domainHashHex: "02".repeat(32), sessionKind: 0 });
      expect(response.status).toBe(403);
      expect(connection.sendRawTransaction).not.toHaveBeenCalled();
    });
  });

  it("charges the actual quoted fee atomically so concurrent requests cannot exceed the budget", async () => {
    const connection = rpc();
    await withServer({ connection: connection as unknown as Connection, dailyBudgetLamports: 10_000n }, async (base, server) => {
      const responses = await Promise.all([post(base, "snapshot", snapshot()), post(base, "snapshot", snapshot())]);
      expect(responses.map((r) => r.status).sort()).toEqual([200, 503]);
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(1);
      expect(await spent(base, server)).toBe("10000");
    });
  });

  it("keeps an ambiguous broadcast charged, but does not charge a preparation failure", async () => {
    const connection = rpc();
    connection.getLatestBlockhashAndContext.mockRejectedValueOnce(new Error("RPC unavailable"));
    connection.sendRawTransaction.mockRejectedValueOnce(new Error("response lost after broadcast"));
    await withServer({ connection: connection as unknown as Connection, dailyBudgetLamports: 10_000n }, async (base, server) => {
      expect((await post(base, "snapshot", snapshot())).status).toBe(500);
      expect(await spent(base, server)).toBe("0");
      expect((await post(base, "snapshot", snapshot())).status).toBe(202);
      expect((await post(base, "snapshot", snapshot())).status).toBe(503);
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(1);
    });
  });

  it("refuses changed request content, oversized fees and new admission during drain", async () => {
    const connection = rpc();
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const body = snapshot();
      expect((await post(base, "snapshot", body)).status).toBe(200);
      expect((await post(base, "snapshot", { ...body, holding: Keypair.generate().publicKey.toBase58() })).status).toBe(409);
      expect((await post(base, "snapshot", body)).status).toBe(200);
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(1);
      connection.getFeeForMessage.mockResolvedValueOnce({ context: { slot: 999 }, value: 20_001 });
      expect((await post(base, "snapshot", snapshot())).status).toBe(503);
      server.drain();
      expect((await post(base, "snapshot", snapshot())).status).toBe(503);
      expect((await fetch(`${base}/submissions/${body.requestIdHex}`)).status).toBe(503);
      expect(server.active).toBe(0);
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(1);
    });
  });

  it("simulates before reserving, so invalid proofs cannot exhaust the budget or leave unsettled records", async () => {
    const connection = rpc();
    connection.failSimulation({ InstructionError: [1, { Custom: 6000 }] });
    // A single pocket creation (rent plus fee) uses this whole budget; refused simulations must not count.
    await withServer({ connection: connection as unknown as Connection, dailyBudgetLamports: 30_010_000n }, async (base, server) => {
      for (let i = 0; i < 5; i++) {
        const body = { ...opening(), appIdHex: randomBytes(32).toString("hex"), requestIdHex: randomBytes(32).toString("hex") };
        const response = await post(base, "open-session", body);
        expect(response.status).toBe(422);
        expect(await response.text()).not.toContain("SYNTHETIC_PROVIDER_LOG");
        expect((await fetch(`${base}/submissions/${body.requestIdHex}`)).status).toBe(404);
      }
      expect(connection.sendRawTransaction).not.toHaveBeenCalled();
      expect(await spent(base, server)).toBe("0");
      expect(server.operations.snapshot()).toMatchObject({ retainedRecords: 0, unsettledLamports: "0" });
      const [refused, config] = connection.simulateTransaction.mock.calls[0]!;
      // The provider never receives a broadcastable transaction before its journal record exists.
      expect(config).toMatchObject({ sigVerify: false, replaceRecentBlockhash: false, commitment: "confirmed" });
      expect(refused.signatures.every(signature => signature.every(byte => byte === 0))).toBe(true);
      connection.failSimulation(null);
      expect((await post(base, "open-session", opening())).status).toBe(200);
      const [simulated] = connection.simulateTransaction.mock.calls.at(-1)!;
      const sent = Transaction.from(connection.sendRawTransaction.mock.calls[0]![0]);
      expect(Buffer.from(simulated.message.serialize()).equals(sent.serializeMessage())).toBe(true);
      expect(await spent(base, server)).toBe("30010000");
    });
  });

  it("reserves nothing when simulation evidence is unavailable or stale, and the same request can retry", async () => {
    const connection = rpc();
    await withServer({ connection: connection as unknown as Connection }, async (base, server) => {
      const body = { ...opening(), requestIdHex: randomBytes(32).toString("hex") };
      connection.simulateTransaction.mockRejectedValueOnce(new Error("SYNTHETIC_PROVIDER_SECRET"));
      const unavailable = await post(base, "open-session", body);
      expect(unavailable.status).toBe(503); expect(await unavailable.text()).not.toContain("SYNTHETIC_PROVIDER_SECRET");
      connection.simulateTransaction.mockResolvedValueOnce({ context: { slot: 1 }, value: { err: null, logs: [], unitsConsumed: 1 } });
      expect((await post(base, "open-session", body)).status).toBe(503);
      expect((await fetch(`${base}/submissions/${body.requestIdHex}`)).status).toBe(404);
      expect(connection.sendRawTransaction).not.toHaveBeenCalled();
      expect(await spent(base, server)).toBe("0");
      expect((await post(base, "open-session", body)).status).toBe(200);
      expect(connection.sendRawTransaction).toHaveBeenCalledOnce();
    });
  });

  it("pays and budgets the census fee it read, and refuses a fee above its limit", async () => {
    const connection = rpc(1_000_000_000, 100_000n);
    await withServer({ connection: connection as unknown as Connection, maxSnapshotFeeLamports: 100_000n }, async (base, server) => {
      expect((await post(base, "snapshot", snapshot())).status).toBe(200);
      expect(await spent(base, server)).toBe("110000"); // network fee plus census fee
      const sent = Transaction.from(connection.sendRawTransaction.mock.calls[0]![0]);
      expect(sent.instructions).toHaveLength(1); // a snapshot transaction holds nothing else
      expect(sent.instructions[0]!.programId.equals(CENSUS)).toBe(true);
      expect(sent.instructions[0]!.data.subarray(8).readBigUInt64LE(0)).toBe(100_000n); // the fee read is the maximum paid
      connection.setSnapshotFee(100_001n);
      expect((await post(base, "snapshot", snapshot())).status).toBe(503);
      connection.getAccountInfo.mockResolvedValueOnce(null);
      expect((await post(base, "snapshot", snapshot())).status).toBe(503);
      expect(connection.sendRawTransaction).toHaveBeenCalledTimes(1);
      expect(await spent(base, server)).toBe("110000");
    });
  });

  it("rejects malformed bodies with a client error before any paid operation", async () => {
    await withServer({}, async (base, server) => {
      for (const path of ["snapshot", "register", "open-session", "owner-action"]) {
        expect((await post(base, path, null)).status).toBe(400);
      }
    });
  });

  it("refuses an over-long key or amount in any field without decoding it", async () => {
    // Base58 decoding is quadratic: this is what decoding the same text once costs on this machine.
    const long = "z".repeat(40_000), started = performance.now();
    expect(() => new PublicKey(long)).toThrow();
    const decoding = performance.now() - started;
    const key = payer.publicKey.toBase58(), hex = (bytes: number) => "00".repeat(bytes);
    const proof = { proofAHex: hex(64), proofBHex: hex(128), proofCHex: hex(64), registryRootHex: hex(32), validUntil: "1800001800" };
    const sweep = { ...proof, action: "sweep", pocket: key, home: key };
    await withServer({}, async base => {
      const cases: [string, unknown][] = [
        ["register", { walletPubkey: long }], ["snapshot", { ...snapshot(), wallet: long }], ["snapshot", { ...snapshot(), holding: long }],
        ["open-session", { ...opening(), mint: long }], ["open-session", { ...opening(), home: long }],
        ["open-session", { ...opening(), policy: { ...opening().policy, allowedOutMints: [long] } }],
        ["open-session", { ...opening(), policy: { ...opening().policy, oracleFeeds: [{ mint: long, feedIdHex: hex(32), decimals: 6 }] } }],
        ["open-session", { ...opening(), policy: { ...opening().policy, speculative: { dailyBuyCapUsdE6: "1", maxCostExposureUsdE6: "1", maxPositions: 1, baseMints: [long] } } }],
        ["open-session", { ...opening(), threshold: "9".repeat(50_000) }],
        ["owner-action", { ...sweep, validUntil: "9".repeat(50_000) }],
        ["owner-action", { ...sweep, pocket: long }], ["owner-action", { ...sweep, home: long }],
        ["owner-action", { ...sweep, tokenPairs: [{ source: long }] }], ["owner-action", { ...sweep, tokenPairs: [{ source: key, destination: long }] }],
        ["owner-action", { ...sweep, tokenPairs: [{ source: key, mint: long }] }],
      ];
      for (const [path, body] of cases) {
        const sent = performance.now(), response = await post(base, path, body), elapsed = performance.now() - sent;
        expect(response.status, JSON.stringify(await response.json())).toBe(400);
        expect(elapsed, `${path} ${Object.keys(body as object).join()}`).toBeLessThan(decoding / 2);
      }
    });
  }, 60_000);
  it("answers every refusal with its message and a stable code", async () => {
    const connection = rpc(1_000_000_000, 100_000n);
    await withServer({ connection: connection as unknown as Connection, maxSnapshotFeeLamports: 100_000n, allowedDomainHashes: new Set() },
      async (base, server) => {
        const body = async (response: Response) => ({ status: response.status, ...(await response.json() as Record<string, unknown>) });
        expect(await body(await post(base, "snapshot", null))).toEqual({ status: 400, error: "expected a JSON object", code: "bad_request" });
        expect(await body(await post(base, "open-session", { ...opening(), requestIdHex: randomBytes(32).toString("hex") })))
          .toEqual({ status: 403, error: "this relayer only creates pockets for its partner apps", code: "partner_only" });
        const first = snapshot();
        expect((await post(base, "snapshot", first)).status).toBe(200);
        expect(await body(await post(base, "snapshot", { ...first, holding: Keypair.generate().publicKey.toBase58() })))
          .toEqual({ status: 409, error: "request ID is bound to different content", code: "request_conflict" });
        expect(await body(await post(base, "snapshot", { ...snapshot(), wallet: first.wallet })))
          .toEqual({ status: 429, error: "that holding was snapshotted less than a minute ago", code: "snapshot_cooldown" });
        connection.setSnapshotFee(100_001n);
        expect(await body(await post(base, "snapshot", snapshot())))
          .toEqual({ status: 503, error: "census snapshot fee exceeds this relayer's limit", code: "snapshot_fee_too_high" });
        connection.setSnapshotFee(100_000n);
        connection.failSimulation({ InstructionError: [0, "Custom"] });
        expect(await body(await post(base, "snapshot", snapshot())))
          .toEqual({ status: 422, error: "transaction failed simulation; nothing was reserved or broadcast", code: "simulation_failed" });
        expect(await body(await fetch(`${base}/submissions/${"ab".repeat(32)}`)))
          .toEqual({ status: 404, error: "submission not found", code: "not_found" });
        server.drain();
        expect(await body(await post(base, "snapshot", snapshot()))).toEqual({ status: 503, error: "relayer is draining", code: "draining" });
      });
  });

  it("gives every fixed refusal message in the relayer sources a specific code", () => {
    const dir = new URL("../src/", import.meta.url);
    const thrown = readdirSync(dir).filter(name => name.endsWith(".ts")).flatMap(name =>
      [...readFileSync(new URL(name, dir), "utf8").matchAll(/new HttpError\((\d{3}), "([^"]+)"\)/g)].map(m => [Number(m[1]), m[2]!] as const));
    expect(thrown.length).toBeGreaterThan(15);
    for (const [status, message] of thrown) {
      const code = relayerErrorCode(status, message);
      expect(code, `${status} ${message}`).toMatch(/^[a-z_]+$/);
      // A 503 or 429 must say which one: clients act differently on budget, cooldown or readiness.
      if (status === 503 || status === 429) expect(code, message).not.toBe(status === 503 ? "unavailable" : "unknown");
    }
    expect(relayerErrorCode(400, "walletPubkey required")).toBe("bad_request");
    expect(relayerErrorCode(418, "teapot")).toBe("unknown");
  });
});
