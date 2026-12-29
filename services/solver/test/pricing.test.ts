/** The server's own quoting defaults: nothing given away, and no quote against an old price. */
import { afterEach, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { Keypair, PublicKey, type Connection } from "@solana/web3.js";
import { ed25519 } from "@noble/curves/ed25519";
import { POCKET_PROGRAM_ID, PYTH_RECEIVER_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, bytesToHex, conservativePolicy, domainHash, fieldToBytes32,
  intentHash, policyHash, pythPushFeedAddress } from "@ghostlink/common";
import { POCKET, encodePocketAccount, pocketPda } from "@ghostlink/service-kit";
import { buildServer } from "../src/server.js";
import { SubmissionJournal } from "../src/journal.js";

/** The policies below need price feeds to be able to trade. */
const FEEDS = [1, 2].map(b => ({ mint: new Uint8Array(32).fill(b), feedId: new Uint8Array(32).fill(b + 2), decimals: 6 }));

const cleanups: (() => void | Promise<void>)[] = [];
afterEach(async () => { for (const close of cleanups.splice(0).reverse()) await close(); });

/** A solver with one priced pair, and a pocket whose policy accepts prices up to `maxPriceAgeSecs` old. */
async function quoting(maxPriceAgeSecs: number, own: { maxPriceAgeSeconds?: number; minMarginBps?: number } = {}) {
  let slot = 1000;
  const genesis = Keypair.generate().publicKey.toBase58(), solver = Keypair.generate(), session = Keypair.generate();
  const policy = { ...conservativePolicy({ oracleFeeds: FEEDS }), maxPriceAgeSecs }, appId = fieldToBytes32(23n), pocket = pocketPda(appId);
  const account = (owner: string | PublicKey, data: Buffer) => ({ owner: new PublicKey(owner), data, executable: false, lamports: 1 });
  const accounts = new Map([[pocket.toBase58(), account(POCKET, encodePocketAccount({ appId, domainHash: fieldToBytes32(domainHash("https://bot.example.com")),
    home: solver.publicKey, sessionKey: Buffer.concat([session.publicKey.toBuffer(), Buffer.alloc(1)]), sessionExpirySlot: 100_000n, policy,
    bump: PublicKey.findProgramAddressSync([Buffer.from("pocket"), Buffer.from(appId)], POCKET)[1], maxSessionExpirySlot: 100_000n }))]]);
  /** A 6-decimal mint at $1.00 with a push-feed account published `age` seconds ago. */
  const priced = (fill: number) => {
    const mint = PublicKey.unique(), feedId = new Uint8Array(32).fill(fill), address = new PublicKey(pythPushFeedAddress(feedId).address).toBase58();
    const mintData = Buffer.alloc(82); mintData[44] = 6; mintData[45] = 1;
    accounts.set(mint.toBase58(), account(SPL_TOKEN_PROGRAM_ID, mintData));
    const publish = (age: number) => {
      const data = Buffer.alloc(134); Buffer.from([34, 241, 35, 99, 157, 126, 244, 205]).copy(data); data[40] = 1; Buffer.from(feedId).copy(data, 41);
      data.writeBigInt64LE(100_000_000n, 73); data.writeInt32LE(-8, 89);
      data.writeBigInt64LE(BigInt(Math.floor(Date.now() / 1000) - age), 93); data.writeBigUInt64LE(BigInt(slot), 125);
      accounts.set(address, account(PYTH_RECEIVER_PROGRAM_ID, data));
    };
    publish(0); return { mint, address, publish };
  };
  const input = priced(1), output = priced(2);
  const connection = {
    getGenesisHash: vi.fn(async () => genesis),
    getBalanceAndContext: vi.fn(async () => ({ context: { slot: ++slot }, value: 10_000_000 })),
    getSlot: vi.fn(async () => slot),
    getAccountInfo: vi.fn(async (key: PublicKey) => accounts.get(key.toBase58()) ?? null),
    getAccountInfoAndContext: vi.fn(async (key: PublicKey) => ({ context: { slot }, value: accounts.get(key.toBase58()) ?? null })),
  };
  const dir = mkdtempSync(join(tmpdir(), "ghostlink-solver-pricing-")), key = randomBytes(32);
  const journal = new SubmissionJournal(join(dir, "journal.sqlite"), key,
    { genesisHash: genesis, solver: solver.publicKey.toBase58(), pocketProgram: POCKET_PROGRAM_ID });
  cleanups.push(() => { journal.close(); key.fill(0); rmSync(dir, { recursive: true, force: true }); });
  const plan = vi.fn(async () => { throw new Error("quote accepted; planning is not under test"); });
  const server = buildServer({ connection: connection as unknown as Connection, journal, keypair: solver, planner: { plan }, ...own,
    priceAccounts: { [input.mint.toBase58()]: input.address, [output.mint.toBase58()]: output.address } });
  server.listen(0, "127.0.0.1"); await once(server, "listening");
  cleanups.push(() => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); }));
  await server.operations.refresh(); await server.operations.refresh();
  const { port } = server.address() as { port: number };
  let nonce = 0n;
  const post = async (inMax: bigint, outMin: bigint) => {
    const value = { pocket: pocket.toBytes(), nonce: nonce++, inMint: input.mint.toBytes(), inMax, outMint: output.mint.toBytes(), outMin,
      deadlineSlot: 50_000n, policyHash: policyHash(policy) };
    const response = await fetch(`http://127.0.0.1:${port}/intent`, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ pocket: pocket.toBase58(), nonce: value.nonce.toString(), inMint: input.mint.toBase58(), inMax: inMax.toString(),
        outMint: output.mint.toBase58(), outMin: outMin.toString(), deadlineSlot: "50000", policyHashHex: bytesToHex(value.policyHash), sessionKind: 0,
        sessionKeyHex: bytesToHex(session.publicKey.toBytes()), signatureHex: bytesToHex(ed25519.sign(intentHash(value), session.secretKey.subarray(0, 32))) }) });
    return { status: response.status, error: (await response.json() as { error: string }).error };
  };
  return { input, output, plan, post };
}

const TOO_OLD = { status: 503, error: "price is too old to quote; retry the identical signed intent" };

it("quotes at most the input's value by default, and never against an old price", async () => {
  const { input, output, plan, post } = await quoting(300);
  expect((await post(1_000_000n, 1_000_000n)).status).toBe(503); expect(plan).toHaveBeenCalledTimes(1);
  // One unit above the input's value would be a gift from the solver's inventory.
  expect(await post(1_000_000n, 1_000_001n)).toEqual({ status: 400, error: "intent asks for more than the input is worth" });
  for (const side of [input, output]) {
    side.publish(120);
    expect(await post(1_000_000n, 900_000n)).toEqual(TOO_OLD);
    side.publish(0);
  }
  expect(plan).toHaveBeenCalledTimes(1);
  expect((await post(1_000_000n, 900_000n)).status).toBe(503); expect(plan).toHaveBeenCalledTimes(2);
});

it("holds takers to the operator's margin", async () => {
  const { post, plan } = await quoting(300, { minMarginBps: 50 });
  expect(await post(1_000_000n, 995_001n)).toEqual({ status: 400, error: "intent leaves the solver less than its margin of 50 bps" });
  expect(plan).not.toHaveBeenCalled();
  expect((await post(1_000_000n, 995_000n)).status).toBe(503); expect(plan).toHaveBeenCalledTimes(1);
});

it.each([["the pocket's policy", 30, undefined], ["the operator", 300, { maxPriceAgeSeconds: 30 }]])("plans no route for a price older than the limit of %s when that is the stricter one", async (_, policyLimit, own) => {
  const { input, plan, post } = await quoting(policyLimit, own);
  input.publish(60); expect(await post(1_000_000n, 900_000n)).toEqual(TOO_OLD); expect(plan).not.toHaveBeenCalled();
  input.publish(10); await post(1_000_000n, 900_000n); expect(plan).toHaveBeenCalledOnce();
});
