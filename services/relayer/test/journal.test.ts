import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { DatabaseSync } from "node:sqlite";
import { Connection, Keypair, SystemProgram, Transaction } from "@solana/web3.js";
import bs58 from "bs58";
import { POCKET, REGISTRY, CENSUS } from "@ghostlink/service-kit";
import { EncryptedSqlite } from "@ghostlink/service-kit/storage";
import { RelayerJournal, type RelayerLimits, type RelayerPacket, type RelayerWork } from "../src/journal.js";
import { RelayerSubmission, requestIdentity } from "../src/submission.js";
import { reconcileRetainedRelayerOperations } from "../src/reconciliation.js";
import { buildServer } from "../src/server.js";

const cleanup: (() => void)[] = [];
afterEach(() => { for (const fn of cleanup.reverse()) fn(); cleanup.length = 0; });
function world() {
  const dir = mkdtempSync(join(tmpdir(), "relayer-journal-")); cleanup.push(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, "journal.db"), key = randomBytes(32), payer = Keypair.generate();
  const scope = { genesisHash: Keypair.generate().publicKey.toBase58(), payer: payer.publicKey.toBase58(), pocket: POCKET.toBase58(), registry: REGISTRY.toBase58(), census: CENSUS.toBase58() };
  const open = (file = path, budget = 100000n) => { const j = new RelayerJournal(file, key, scope, budget); cleanup.push(() => j.close()); return j; };
  const chain = {
    getBalanceAndContext: vi.fn(async () => ({ context: { slot: 50 }, value: 1_000_000_000 })),
    getGenesisHash: vi.fn(async () => scope.genesisHash),
    getSignatureStatuses: vi.fn(async () => ({ context: { slot: 50 }, value: [null] as any[] })),
    getBlockHeight: vi.fn(async () => 50),
    simulateTransaction: vi.fn(async () => ({ context: { slot: 50 }, value: { err: null as unknown, logs: [] as string[] } })),
    sendRawTransaction: vi.fn(async (bytes: Uint8Array) => { throw new Error("SYNTHETIC_LOST_REPLY"); return bs58.encode(Transaction.from(bytes).signature!); }),
    confirmTransaction: vi.fn(async () => ({ value: { err: null } })),
  };
  const make = vi.fn(async () => {
    const extra = Keypair.generate(), blockhash = Keypair.generate().publicKey.toBase58();
    const tx = new Transaction({ feePayer: payer.publicKey, blockhash, lastValidBlockHeight: 100 })
      .add(SystemProgram.createAccount({ fromPubkey: payer.publicKey, newAccountPubkey: extra.publicKey, lamports: 100, space: 0, programId: SystemProgram.programId }));
    tx.sign(payer, extra);
    return { rawBase64: tx.serialize().toString("base64"), signature: bs58.encode(tx.signature!), blockhash, lastValidBlockHeight: 100, minContextSlot: 50, feeLamports: "10000", rentLamports: "100",
      tokenPairs: [{ source: payer.publicKey.toBase58(), destination: extra.publicKey.toBase58(), mint: SystemProgram.programId.toBase58() }] };
  });
  return { dir, path, key, scope, open, chain, make, submit: (j: RelayerJournal) => new RelayerSubmission(chain as unknown as Connection, j) };
}
const id = "01".repeat(32), digest = "02".repeat(32);
/** A chain past the packet's last valid height (100) whose history reaches back before the packet. */
function expired(base: ReturnType<typeof world>["chain"], finalizedHeight: number) {
  const chain = { ...base, finalizedHeight,
    getBlockHeight: vi.fn(async (config?: { commitment?: string }) => config?.commitment === "finalized" ? chain.finalizedHeight : 101),
    getSignatureStatuses: vi.fn(async (): Promise<any> => ({ context: { slot: 200 }, value: [null] })),
    isBlockhashValid: vi.fn(async () => ({ context: { slot: 160 }, value: false })),
    getFirstAvailableBlock: vi.fn(async () => 50) };
  return chain;
}
const transactionHistory = (packet: Pick<RelayerPacket, "rawBase64">) => {
  const tx = Transaction.from(Buffer.from(packet.rawBase64, "base64"));
  return { slot: 60, transaction: { message: tx.compileMessage(), signatures: tx.signatures.map(s => bs58.encode(s.signature!)) },
    meta: { err: null, fee: 10000 } };
};

describe("relayer backup quarantine and retained-history reconciliation", () => {
  it("restores an old encrypted snapshot without enabling any paid submission", async () => {
    const w = world(), live = w.open(), archive = join(w.dir, "backup.enc");
    await w.submit(live).submit(id, digest, w.make);
    await live.backupTo(archive);
    const newer = "03".repeat(32);
    await w.submit(live).submit(newer, digest, w.make);
    const restored = RelayerJournal.restoreBackup(archive, join(w.dir, "restored"), w.key, w.scope);
    expect(() => w.open(restored)).toThrow(/restored/);
    const audit = RelayerJournal.openForMaintenance(restored, w.key, w.scope); cleanup.push(() => audit.close());
    expect(audit.get(id)).toEqual(live.get(id)); expect(audit.get(newer)).toBeUndefined();
    expect(audit.spent()).toBe(10100n); expect(live.spent()).toBe(20200n);
    expect(audit.recoveryId).toMatch(/^[0-9a-f]{64}$/);
    w.chain.sendRawTransaction.mockClear(); w.make.mockClear(); w.chain.getGenesisHash.mockClear();
    for (const requestId of [id, newer]) await expect(w.submit(audit).submit(requestId, digest, w.make)).rejects.toThrow(/forbids/);
    expect(() => audit.claim(id, digest)).toThrow(/forbids/);
    expect(() => audit.prepare(id, "stale-lease", live.get(id)!.packet!, { balanceLamports: 999999999n, slot: 100, minimumReserveLamports: 0n })).toThrow(/forbids/);
    expect(() => audit.release(id, "stale-lease")).toThrow(/forbids/);
    expect(() => buildServer({ connection: w.chain as unknown as Connection, payer: Keypair.generate(), journal: audit })).toThrow(/forbids/);
    expect(w.chain.sendRawTransaction).not.toHaveBeenCalled(); expect(w.chain.getGenesisHash).not.toHaveBeenCalled(); expect(w.make).not.toHaveBeenCalled();
    expect(readFileSync(archive).includes(live.get(id)!.packet!.rawBase64)).toBe(false);
    expect(() => RelayerJournal.restoreBackup(archive, join(w.dir, "wrong-key"), randomBytes(32), w.scope)).toThrow();
    expect(() => RelayerJournal.restoreBackup(archive, join(w.dir, "wrong-scope"), w.key, { ...w.scope, genesisHash: Keypair.generate().publicKey.toBase58() })).toThrow();
  });

  it("independently verifies exact finalized packets but never certifies snapshot completeness or resumes payment", async () => {
    const w = world(), j = w.open(); await w.submit(j).submit(id, digest, w.make);
    const archive = join(w.dir, "backup.enc"); await j.backupTo(archive);
    const file = RelayerJournal.restoreBackup(archive, join(w.dir, "restore"), w.key, w.scope);
    const audit = RelayerJournal.openForMaintenance(file, w.key, w.scope); cleanup.push(() => audit.close());
    const history = transactionHistory(j.get(id)!.packet!);
    const chain = { ...w.chain, getSlot: vi.fn(async () => 100), getTransaction: vi.fn(async () => history) };
    chain.sendRawTransaction.mockClear();
    const report = await reconcileRetainedRelayerOperations(chain as unknown as Connection, audit);
    expect(report).toMatchObject({ entries: [{ requestIdHex: id, outcome: "verified-finalized", slot: 60 }],
      historyCompleteness: "not-established", paidResumptionAllowed: false });
    expect(audit.inspect(100)).toMatchObject({ spent: 10100n, unsettled: 0n });
    expect(audit.get(id)!.packet).toEqual(j.get(id)!.packet);
    expect(chain.sendRawTransaction).not.toHaveBeenCalled();
    expect(() => w.open(file)).toThrow(/restored/);
    const next = randomBytes(32); audit.rotateKey(next);
    expect(() => RelayerJournal.openForMaintenance(file, w.key, w.scope)).toThrow();
    expect(() => new RelayerJournal(file, next, w.scope)).toThrow(/restored/);
    const archive2 = join(w.dir, "backup2.enc"); await audit.backupTo(archive2);
    const second = RelayerJournal.openForMaintenance(RelayerJournal.restoreBackup(archive2, join(w.dir, "restore2"), next, w.scope), next, w.scope);
    cleanup.push(() => second.close()); expect(second.recoveryId).not.toBe(audit.recoveryId);
    expect(second.get(id)).toEqual(audit.get(id)); expect(() => second.claim(id, digest)).toThrow(/forbids/);
  });

  it("keeps missing, substituted, conflicting and stale history unresolved without releasing funds", async () => {
    const w = world(), j = w.open(); await w.submit(j).submit(id, digest, w.make);
    const packet = j.get(id)!.packet!, good = transactionHistory(packet);
    const getTransaction = vi.fn(async (): Promise<any> => null);
    const chain = { ...w.chain, getSlot: vi.fn(async () => 100), getTransaction };
    for (const [response, outcome] of [
      [null, "unresolved"], [transactionHistory(await w.make()), "conflict"],
      [{ ...good, slot: 101 }, "conflict"], [{ ...good, meta: { err: null, fee: 10001 } }, "conflict"],
    ] as const) {
      getTransaction.mockResolvedValueOnce(response);
      expect((await reconcileRetainedRelayerOperations(chain as unknown as Connection, j)).entries[0]!.outcome).toBe(outcome);
      expect(j.inspect(100).unsettled).toBe(10100n);
    }
    getTransaction.mockRejectedValueOnce(new Error("synthetic private RPC URL and credential"));
    expect(JSON.stringify(await reconcileRetainedRelayerOperations(chain as unknown as Connection, j))).not.toContain("credential");
    chain.getSlot.mockResolvedValueOnce(49);
    await expect(reconcileRetainedRelayerOperations(chain as unknown as Connection, j)).rejects.toThrow(/stale/);
    chain.getGenesisHash.mockResolvedValueOnce(Keypair.generate().publicKey.toBase58());
    await expect(reconcileRetainedRelayerOperations(chain as unknown as Connection, j)).rejects.toThrow(/chain mismatch/);
    getTransaction.mockResolvedValueOnce(good); await reconcileRetainedRelayerOperations(chain as unknown as Connection, j);
    getTransaction.mockResolvedValueOnce({ ...good, meta: { err: { InstructionError: [0, "InvalidArgument"] }, fee: 10000 } });
    expect((await reconcileRetainedRelayerOperations(chain as unknown as Connection, j)).entries[0]!.reason).toBe("saved_finality_mismatch");
    expect(j.get(id)!.observation.state).toBe("finalized");
  });

  it("settles a packet that provably never landed, and only with evidence for the whole range it could land in", async () => {
    const w = world(), j = w.open(); await w.submit(j).submit(id, digest, w.make); await w.submit(j).submit("03".repeat(32), digest, w.make);
    const landed = transactionHistory(j.get("03".repeat(32))!.packet!), evidence = expired(w.chain, 101);
    const chain = { ...evidence, getSlot: vi.fn(async () => 200), getTransaction: vi.fn(async (signature: string) => signature === landed.transaction.signatures[0] ? landed : null) };
    const run = async () => (await reconcileRetainedRelayerOperations(chain as unknown as Connection, j)).entries.map(e => [e.outcome, e.reason]);
    chain.getFirstAvailableBlock.mockResolvedValueOnce(51); // This provider no longer holds the first block that could contain it.
    expect(await run()).toEqual([["unresolved", "finalized_history_unavailable"], ["verified-finalized", undefined]]);
    expect(j.inspect(200)).toMatchObject({ spent: 20200n, unsettled: 10100n });
    expect(await run()).toEqual([["verified-expired", undefined], ["verified-finalized", undefined]]);
    expect(j.inspect(200)).toMatchObject({ spent: 10100n, unsettled: 0n, reconcileIds: [] });
    expect(await run()).toEqual([["verified-expired", undefined], ["verified-finalized", undefined]]); // Settling twice changes nothing.
    chain.getTransaction.mockResolvedValueOnce(transactionHistory(j.get(id)!.packet!)); // Better history can still contradict it.
    expect((await run())[0]).toEqual(["conflict", "saved_expiry_mismatch"]);
  });

  it("pages authenticated records and bounds concurrent history requests", async () => {
    const w = world(), j = w.open(), packets = new Map<string, ReturnType<typeof transactionHistory>>();
    for (let i = 1; i <= 8; i++) {
      const recordId = i.toString(16).padStart(64, "0"); await w.submit(j).submit(recordId, digest, w.make);
      const packet = j.get(recordId)!.packet!; packets.set(packet.signature, transactionHistory(packet));
    }
    const first = j.page(undefined, 3), second = j.page(first.nextCursor, 3), third = j.page(second.nextCursor, 3);
    expect([...first.records, ...second.records, ...third.records]).toHaveLength(8); expect(third.nextCursor).toBeUndefined();
    expect(() => j.page("bad")).toThrow(); expect(() => j.page(undefined, 101)).toThrow();
    let active = 0, maximum = 0;
    const chain = { ...w.chain, getSlot: async () => 100, getTransaction: async (signature: string) => {
      active++; maximum = Math.max(maximum, active); await new Promise(resolve => setTimeout(resolve, 5)); active--; return packets.get(signature)!;
    } };
    const report = await reconcileRetainedRelayerOperations(chain as unknown as Connection, j);
    expect(maximum).toBe(4); expect(report.entries.every(e => e.outcome === "verified-finalized")).toBe(true);
  });

  it("runs the actual operator backup/restore/inspect/rotate commands without a payer key", async () => {
    const w = world(), j = w.open(); await w.submit(j).submit(id, digest, w.make);
    const scopeFile = join(w.dir, "scope.json"), keyFile = join(w.dir, "key"), nextFile = join(w.dir, "next-key");
    writeFileSync(scopeFile, JSON.stringify(w.scope)); writeFileSync(keyFile, w.key); writeFileSync(nextFile, randomBytes(32));
    const cli = (args: string[], path = w.path, storageKey = keyFile) => spawnSync(process.execPath, [join(process.cwd(), "dist/maintenance.js"), ...args], {
      encoding: "utf8", timeout: 10000, env: { ...process.env, GHOSTLINK_RELAYER_KEYPAIR: "", RELAYER_JOURNAL_PATH: path,
        RELAYER_JOURNAL_KEY_PATH: storageKey, RELAYER_MAINTENANCE_SCOPE_PATH: scopeFile },
    });
    const archive = join(w.dir, "cli.enc"), restored = join(w.dir, "cli-restored"), output = join(w.dir, "report.json");
    for (const args of [["backup", archive], ["restore", archive, restored]]) {
      const result = cli(args); expect(result.status, result.stderr).toBe(0);
    }
    const file = join(restored, "state.sqlite");
    expect(cli(["inspect", output], file).status).toBe(0);
    const report = JSON.parse(readFileSync(output, "utf8")); expect(report.records[0].receipt.signature).toBe(j.get(id)!.packet!.signature);
    expect(report.paidResumptionAllowed).toBe(false); expect(readFileSync(output, "utf8")).not.toContain(j.get(id)!.packet!.rawBase64);
    expect(cli(["inspect", output], file).status).toBe(1); // Never overwrite an earlier report.
    const stale = RelayerJournal.openForMaintenance(file, w.key, w.scope); cleanup.push(() => stale.close());
    expect(cli(["rotate", nextFile], file).status).toBe(0);
    expect(() => stale.get(id)).toThrow();
    expect(cli(["inspect", join(w.dir, "new-report.json")], file, nextFile).status).toBe(0);
  }, 60_000); // Sequential real process startup needs its own budget on shared CI runners.
});

describe("durable relayer submissions", () => {
  it("resumes identical signed bytes and auxiliary destinations after restart, then reconciles without another send", async () => {
    const w = world(), a = w.open();
    const first = await w.submit(a).submit(id, digest, w.make); a.close();
    const b = w.open(); const next = await w.submit(b).submit(id, digest, w.make);
    expect(next).toEqual(first); expect(w.make).toHaveBeenCalledOnce(); expect(b.spent()).toBe(10100n);
    expect(new Set(w.chain.sendRawTransaction.mock.calls.map(c => Buffer.from(c[0]).toString("base64"))).size).toBe(1);
    w.chain.getSignatureStatuses.mockResolvedValue({ context: { slot: 52 }, value: [{ slot: 51, confirmationStatus: "finalized", err: null }] });
    expect((await w.submit(b).submit(id, digest, w.make)).state).toBe("finalized");
    expect(w.chain.sendRawTransaction).toHaveBeenCalledTimes(2);
    expect(readFileSync(w.path).includes(first.signature!)).toBe(false);
  });
  it("recovers the committed packet after a child exits before broadcasting", async () => {
    const w = world(), packet = await w.make(), fixture = join(w.dir, "fixture.json");
    writeFileSync(fixture, JSON.stringify({ scope: w.scope, key: w.key.toString("hex"), packet }));
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", `
      import {readFileSync} from 'node:fs'; import {RelayerJournal} from ${JSON.stringify(pathToFileURL(join(process.cwd(), "dist/journal.js")).href)};
      const f=JSON.parse(readFileSync(process.argv[1])); const j=new RelayerJournal(process.argv[2],Buffer.from(f.key,'hex'),f.scope);
      const c=j.claim('${id}','${digest}'); j.prepare('${id}',c.token,f.packet,{balanceLamports:1000000000n,slot:50,minimumReserveLamports:50000000n}); process.exit(23);
    `, fixture, w.path], { encoding: "utf8", timeout: 5000 });
    expect(child.status, child.stderr).toBe(23);
    const j = w.open(); w.make.mockClear(); await w.submit(j).submit(id, digest, w.make);
    expect(w.make).not.toHaveBeenCalled(); expect(j.spent()).toBe(10100n);
    expect(Buffer.from(w.chain.sendRawTransaction.mock.calls[0]![0]).toString("base64")).toBe(packet.rawBase64);
  });
  it("rolls back packet and charge together on a real SQLite commit failure", async () => {
    const w = world(), j = w.open(), fault = new DatabaseSync(w.path); cleanup.push(() => fault.close());
    fault.exec("CREATE TRIGGER fail_packet BEFORE UPDATE ON operations BEGIN SELECT RAISE(ABORT,'disk full'); END");
    await expect(w.submit(j).submit(id, digest, w.make)).rejects.toThrow();
    expect(j.spent()).toBe(0n); expect(j.get(id)).toBeUndefined(); expect(w.chain.sendRawTransaction).not.toHaveBeenCalled();
  });
  it("coordinates competing handles and refuses reused IDs with changed content", async () => {
    const w = world(), a = w.open(), b = w.open();
    await Promise.all([w.submit(a).submit(id, digest, w.make), w.submit(b).submit(id, digest, w.make)]);
    expect(w.make).toHaveBeenCalledOnce(); expect(a.spent()).toBe(10100n);
    await expect(w.submit(b).submit(id, "03".repeat(32), w.make)).rejects.toMatchObject({ status: 409 });
  });
  it("atomically reserves shared payer liquidity and only releases it after a covered finalized receipt", async () => {
    const w = world(), a = w.open(), b = w.open();
    w.chain.getBalanceAndContext.mockResolvedValue({ context: { slot: 50 }, value: 50_010_100 });
    const other = "03".repeat(32);
    const results = await Promise.allSettled([w.submit(a).submit(id, digest, w.make), w.submit(b).submit(other, digest, w.make)]);
    expect(results.filter(r => r.status === "fulfilled")).toHaveLength(1);
    expect(results.find(r => r.status === "rejected")).toMatchObject({ reason: { status: 503 } });
    expect(a.spent()).toBe(10100n); expect(w.chain.sendRawTransaction).toHaveBeenCalledOnce();
    const winner = a.get(id)?.packet ? id : other, loser = winner === id ? other : id;
    expect(a.inspect(50).unsettled).toBe(10100n);
    expect(a.inspect(50, Date.now() + 86_400_001)).toMatchObject({ spent: 0n, unsettled: 10100n });
    w.chain.getSignatureStatuses.mockResolvedValue({ context: { slot: 52 }, value: [{ slot: 51, confirmationStatus: "confirmed", err: null }] });
    await w.submit(a).status(winner);
    expect(a.inspect(52).unsettled).toBe(10100n);
    w.chain.getSignatureStatuses.mockResolvedValue({ context: { slot: 53 }, value: [{ slot: 51, confirmationStatus: "finalized", err: null }] });
    await w.submit(a).status(winner);
    expect(a.inspect(50).unsettled).toBe(10100n);
    expect(a.inspect(51).unsettled).toBe(0n);
    await expect(w.submit(b).submit(loser, digest, w.make)).rejects.toMatchObject({ status: 503 });
    w.chain.getBalanceAndContext.mockResolvedValue({ context: { slot: 53 }, value: 50_010_100 });
    w.chain.getSignatureStatuses.mockResolvedValue({ context: { slot: 53 }, value: [null] });
    await w.submit(b).submit(loser, digest, w.make);
    expect(a.spent()).toBe(20200n); // Finality releases liquidity, never the 24-hour spending reservation.
  });
  it("refuses a stale or invalid payer balance before committing or broadcasting", async () => {
    const w = world(), j = w.open();
    for (const balance of [{ context: { slot: 49 }, value: 1_000_000_000 }, { context: { slot: 50 }, value: NaN }]) {
      w.chain.getBalanceAndContext.mockResolvedValueOnce(balance);
      await expect(w.submit(j).submit(id, digest, w.make)).rejects.toThrow();
      expect(j.get(id)).toBeUndefined(); expect(j.spent()).toBe(0n);
    }
    expect(w.chain.sendRawTransaction).not.toHaveBeenCalled();
  });
  it("does not replace expired, stale, wrong-chain or failed operations", async () => {
    const w = world(), j = w.open(), service = w.submit(j);
    await service.submit(id, digest, w.make); w.chain.sendRawTransaction.mockClear();
    w.chain.getBlockHeight.mockResolvedValue(101);
    expect((await service.submit(id, digest, w.make)).reason).toBe("blockhash_expired_outcome_unavailable");
    w.chain.getSignatureStatuses.mockResolvedValue({ context: { slot: 49 }, value: [null] });
    expect((await service.submit(id, digest, w.make)).state).toBe("unknown");
    w.chain.getSignatureStatuses.mockResolvedValue({ context: { slot: 51 }, value: [{ slot: 50, confirmationStatus: "confirmed", err: { InstructionError: [0, "SYNTHETIC_SECRET"] } }] });
    expect(await service.submit(id, digest, w.make)).toMatchObject({ state: "failed" });
    expect(JSON.stringify(await service.status(id))).not.toContain("SYNTHETIC_SECRET");
    w.chain.getGenesisHash.mockResolvedValue(Keypair.generate().publicKey.toBase58());
    await expect(service.submit(id, digest, w.make)).rejects.toThrow("chain mismatch");
    expect(w.chain.sendRawTransaction).not.toHaveBeenCalled(); expect(w.make).toHaveBeenCalledOnce();
  });
  it("releases an expired packet once finality proves it never landed, and never sends it again", async () => {
    const w = world(), chain = expired(w.chain, 100); let now = 1_800_000_000_000;
    const open = () => { const j = new RelayerJournal(w.path, w.key, w.scope, 100000n, () => now); cleanup.push(() => j.close()); return j; };
    const j = open(), service = new RelayerSubmission(chain as unknown as Connection, j);
    chain.getBlockHeight.mockResolvedValueOnce(50); expect((await service.submit(id, digest, w.make)).state).toBe("unknown"); // Sent, reply lost, then expired.
    const held = { spent: 10100n, unsettled: 10100n, reconcileIds: [id] };
    const stays = async (why: string) => {
      expect(await service.status(id), why).toMatchObject({ state: "unknown", reason: "blockhash_expired_outcome_unavailable" });
      expect(j.inspect(1000), why).toMatchObject(held);
    };
    await stays("the finalized chain is still at the last valid height");
    chain.finalizedHeight = 101;
    chain.isBlockhashValid.mockResolvedValueOnce({ context: { slot: 160 }, value: true }); await stays("the finalized blockhash is still valid");
    chain.isBlockhashValid.mockResolvedValueOnce({ context: { slot: 49 }, value: false }); await stays("the finalized read is older than the packet");
    chain.getFirstAvailableBlock.mockResolvedValueOnce(51); await stays("history starts after the packet could land");
    chain.getFirstAvailableBlock.mockRejectedValueOnce(new Error("method unavailable")); await stays("history cannot be checked");
    chain.getSignatureStatuses.mockResolvedValueOnce({ context: { slot: 200 }, value: [null] })
      .mockResolvedValueOnce({ context: { slot: 200 }, value: [{ slot: 60, confirmationStatus: "finalized", err: null }] }); await stays("the signature appeared after finality");
    chain.getSignatureStatuses.mockResolvedValueOnce({ context: { slot: 200 }, value: [null] })
      .mockResolvedValueOnce({ context: { slot: 159 }, value: [null] }); await stays("the last lookup is older than the finalized read");
    chain.sendRawTransaction.mockClear();
    const receipt = { requestIdHex: id, signature: j.get(id)!.packet!.signature, state: "unknown", reason: "expired_without_landing" };
    expect(await service.status(id)).toMatchObject(receipt);
    expect(j.inspect(1000)).toMatchObject({ records: 1, spent: 0n, unsettled: 0n, reconcileIds: [], prunable: [] });
    // The outcome survives a restart and stays readable for a day; the same request is never prepared or sent again.
    const again = open(); expect(again.inspect(1000)).toEqual(j.inspect(1000));
    expect(await new RelayerSubmission(chain as unknown as Connection, again).submit(id, digest, w.make)).toMatchObject(receipt);
    expect(chain.sendRawTransaction).not.toHaveBeenCalled(); expect(w.make).toHaveBeenCalledOnce();
    now += 86_400_000; expect(j.inspect(1000).prunable).toEqual([id]);
  });
  it("never releases a packet that was seen confirmed", async () => {
    const w = world(), chain = expired(w.chain, 101), j = w.open(), service = new RelayerSubmission(chain as unknown as Connection, j);
    chain.getSignatureStatuses.mockResolvedValueOnce({ context: { slot: 60 }, value: [{ slot: 55, confirmationStatus: "confirmed", err: null }] });
    expect((await service.submit(id, digest, w.make)).state).toBe("confirmed");
    expect((await service.status(id)).state).toBe("confirmed");
    expect(j.inspect(1000)).toMatchObject({ spent: 10100n, unsettled: 10100n, reconcileIds: [id] });
  });
  it("holds one reservation per exclusive key until its outcome is known", async () => {
    const w = world(), chain = expired(w.chain, 101), j = w.open(), service = new RelayerSubmission(chain as unknown as Connection, j);
    const make = async () => ({ ...await w.make(), exclusive: "pocket" }), ids = ["0a", "0b", "0c"].map(byte => byte.repeat(32));
    chain.getBlockHeight.mockResolvedValue(50);
    const results = await Promise.allSettled(ids.map(requestId => service.submit(requestId, digest, make)));
    expect(results.map(r => r.status).sort()).toEqual(["fulfilled", "rejected", "rejected"]);
    for (const r of results) if (r.status === "rejected") expect(r.reason).toMatchObject({ status: 409 });
    expect(j.inspect(50)).toMatchObject({ records: 1, spent: 10100n });
    await service.submit("0d".repeat(32), digest, w.make); // Other work is unaffected.
    const winner = ids[results.findIndex(r => r.status === "fulfilled")]!, loser = ids.find(requestId => requestId !== winner)!;
    chain.getBlockHeight.mockResolvedValue(101); expect((await service.status(winner)).reason).toBe("expired_without_landing");
    await service.submit(loser, digest, make); expect(j.inspect(50)).toMatchObject({ records: 3, spent: 10100n });
  });
  it("refuses an equivalent request that was simulated before the first one landed", async () => {
    const w = world(), chain = expired(w.chain, 50), j = w.open(), service = new RelayerSubmission(chain as unknown as Connection, j);
    chain.getSignatureStatuses.mockResolvedValue({ context: { slot: 60 }, value: [{ slot: 55, confirmationStatus: "confirmed", err: null }] });
    chain.simulateTransaction.mockResolvedValue({ context: { slot: 60 }, value: { err: null, logs: [] } });
    chain.getBalanceAndContext.mockResolvedValue({ context: { slot: 60 }, value: 1_000_000_000 });
    const make = (minContextSlot: number) => async () => ({ ...await w.make(), exclusive: "pocket", minContextSlot });
    expect((await service.submit(id, digest, make(50))).state).toBe("confirmed");
    // It passed simulation, but only because the account was not there yet.
    await expect(service.submit("0b".repeat(32), digest, make(54))).rejects.toMatchObject({ status: 409 });
    expect(j.inspect(60)).toMatchObject({ spent: 10100n }); expect(j.get("0b".repeat(32))?.packet).toBeUndefined();
    expect((await service.submit("0c".repeat(32), digest, make(55))).state).toBe("confirmed"); // Simulated with the result in view.
  });
  it("prunes only settled records and frees capacity, never an unresolved packet or a restored journal", async () => {
    const w = world(); let now = 1_800_000_000_000;
    const j = new RelayerJournal(w.path, w.key, w.scope, 100000n, () => now, 2); cleanup.push(() => j.close());
    const finalized = "0a".repeat(32), unresolved = "0b".repeat(32), later = "0c".repeat(32);
    for (const requestId of [finalized, unresolved]) await w.submit(j).submit(requestId, digest, w.make);
    await expect(w.submit(j).submit(later, digest, w.make)).rejects.toMatchObject({ status: 503 });
    w.chain.getSignatureStatuses.mockResolvedValueOnce({ context: { slot: 52 }, value: [{ slot: 51, confirmationStatus: "finalized", err: null }] });
    expect((await w.submit(j).status(finalized)).state).toBe("finalized");
    now += 86_399_999;
    expect(j.inspect(60).prunable).toEqual([]); // Still inside the 24-hour spending window.
    now += 1;
    expect(j.inspect(50).prunable).toEqual([]); // The balance read does not yet cover its slot.
    expect(j.inspect(60)).toMatchObject({ prunable: [finalized], spent: 0n, unsettled: 10100n });
    expect(j.prune([finalized, unresolved], 60)).toBe(1);
    expect(j.get(finalized)).toBeUndefined(); expect(j.get(unresolved)?.packet).toBeDefined();
    expect(j.inspect(60)).toMatchObject({ records: 1, spent: 0n, unsettled: 10100n, prunable: [] });
    // An expired claim never saved a packet, so nothing can have been broadcast for it.
    const claim = j.claim(later, digest); expect(claim.token).toBeDefined();
    expect(j.inspect(60).prunable).toEqual([]);
    now += 30_000;
    expect(j.prune([later], 60)).toBe(1);
    now += 30 * 86_400_000;
    expect(j.inspect(1_000_000)).toMatchObject({ records: 1, prunable: [], unsettled: 10100n });
    expect(j.prune([unresolved], 1_000_000)).toBe(0);
    const audit = RelayerJournal.openForMaintenance(w.path, w.key, w.scope); cleanup.push(() => audit.close());
    expect(() => audit.prune([unresolved], 1_000_000)).toThrow(/forbids/);
    expect(() => j.prune(["bad"], 60)).toThrow(/retention/);
  });
  it("answers totals without decrypting retained records again, and follows writes from other handles", async () => {
    const w = world(), j = w.open(w.path, 10_000_000n), service = w.submit(j);
    const ids = Array.from({ length: 40 }, (_, i) => (i + 1).toString(16).padStart(64, "0"));
    for (const requestId of ids) await service.submit(requestId, digest, w.make);
    const decrypt = vi.spyOn(EncryptedSqlite.prototype, "open"); cleanup.push(() => decrypt.mockRestore());
    for (let i = 0; i < 20; i++) expect(j.inspect(50)).toMatchObject({ records: 40, spent: 404_000n, unsettled: 404_000n });
    expect(j.spent()).toBe(404_000n);
    expect(decrypt).not.toHaveBeenCalled();
    // One more paid request costs a fixed number of reads, however many records are retained.
    await service.submit("ff".repeat(32), digest, w.make);
    expect(decrypt.mock.calls.length).toBeLessThan(20);
    expect(j.inspect(50)).toMatchObject({ records: 41, spent: 414_100n });
    decrypt.mockClear();
    // Another handle's commits are noticed, and a restart rebuilds the same totals from the records.
    const other = w.open(w.path, 10_000_000n);
    other.observe(ids[0]!, { ...j.get(ids[0]!)!.observation, state: "finalized", confirmationStatus: "finalized", slot: 51 }, 51);
    expect(j.inspect(51)).toMatchObject({ records: 41, spent: 414_100n, unsettled: 404_000n });
    expect(j.inspect(51)).toEqual(other.inspect(51)); expect(w.open(w.path, 10_000_000n).inspect(51)).toEqual(j.inspect(51));
  });
  it("holds part of the budget, balance and record limit for owner actions, across restarts", async () => {
    const w = world(), limits = { ownerReserve: 20_200n, ownerRecords: 2, sweepRentBudget: 150n };
    const open = (records: number) => { const j = new RelayerJournal(w.path, w.key, w.scope, 60_600n, Date.now, records, "active", false, limits); cleanup.push(() => j.close()); return j; };
    const next = (n: number) => n.toString(16).padStart(64, "0"), submit = (j: RelayerJournal, n: number, work: "general" | "owner") => w.submit(j).submit(next(n), digest, w.make, work);
    let j = open(6);
    for (const n of [1, 2, 3, 4]) await submit(j, n, "general"); // 40,400 of 60,600: the rest is the reserve.
    await expect(submit(j, 5, "general")).rejects.toThrow("relayer journal capacity exhausted"); // Two of six records are held too.
    j.close(); j = open(100);
    await expect(submit(j, 5, "general")).rejects.toThrow("relayer daily budget exhausted");
    expect(j.inspect(50)).toMatchObject({ spent: 40_400n, ownerHeld: 20_200n, ownerRecordsHeld: 2, sweepRent: 0n });
    await submit(j, 6, "owner");
    expect(j.inspect(50)).toMatchObject({ spent: 50_500n, ownerHeld: 10_100n, ownerRecordsHeld: 1, sweepRent: 100n });
    await expect(submit(j, 5, "general")).rejects.toThrow("relayer daily budget exhausted"); // What is left stays reserved.
    // Rent for new home accounts has its own cap, so it cannot use up the reserve either.
    await expect(submit(j, 7, "owner")).rejects.toThrow("relayer daily sweep rent budget exhausted");
    w.make.mockImplementationOnce(async () => ({ ...await w.make(), rentLamports: "0" }));
    await submit(j, 7, "owner"); expect(j.spent()).toBe(60_500n);
    await expect(submit(j, 8, "owner")).rejects.toThrow("relayer daily budget exhausted"); // The whole budget still binds everyone.
  });
  it("keeps the payer balance the reserve needs out of reach of general work", async () => {
    const w = world(), j = new RelayerJournal(w.path, w.key, w.scope, 1_000_000n, Date.now, 100, "active", false, { ownerReserve: 100_000n });
    cleanup.push(() => j.close());
    const funded = (value: number) => w.chain.getBalanceAndContext.mockResolvedValueOnce({ context: { slot: 50 }, value });
    funded(50_110_099); await expect(w.submit(j).submit(id, digest, w.make)).rejects.toThrow("relayer funding reserve unavailable");
    funded(50_110_099); await w.submit(j).submit(id, digest, w.make, "owner");
    expect(j.inspect(50)).toMatchObject({ records: 1, spent: 10_100n });
  });
  /** Reserves money for one packet, as a submission does once it has simulated cleanly. */
  function reserve(j: RelayerJournal, n: number, work: RelayerWork, packet: Partial<RelayerPacket> = {}) {
    const requestId = n.toString(16).padStart(64, "0"), { token } = j.claim(requestId, requestId, work);
    try {
      j.prepare(requestId, token!, { rawBase64: "AA==", signature: requestId, blockhash: "unused", lastValidBlockHeight: 100, minContextSlot: 50, feeLamports: "10", rentLamports: "0", ...packet },
        { balanceLamports: 1_000_000_000n, slot: packet.minContextSlot ?? 50, minimumReserveLamports: 0n });
    } catch (error) { j.release(requestId, token!); throw error; }
    return (state: "confirmed" | "finalized" | "failed", confirmationStatus: "confirmed" | "finalized", slot: number) =>
      j.observe(requestId, { requestIdHex: requestId, signature: requestId, state, confirmationStatus, slot }, slot);
  }
  function limited(limits: RelayerLimits, records = 100, budget = 1_000_000n) {
    const w = world(), clock = { now: 1_800_000_000_000 };
    const open = () => { const j = new RelayerJournal(w.path, w.key, w.scope, budget, () => clock.now, records, "active", false, limits); cleanup.push(() => j.close()); return j; };
    return { open, clock };
  }
  it("charges only the network fee of a transaction that failed for good, across restarts", () => {
    const w = limited({ sweepRentBudget: 1000n, pocketSweepRent: 1000n }), j = w.open();
    const sweep = { exclusive: "sweep:a", rentLamports: "900" };
    const seen = reserve(j, 1, "sweep", sweep);
    expect(() => reserve(j, 2, "sweep", { ...sweep, exclusive: "sweep:b" })).toThrow("relayer daily sweep rent budget exhausted");
    seen("failed", "confirmed", 60); // This block can still be replaced by one in which it succeeds.
    expect(j.inspect(60)).toMatchObject({ spent: 910n, unsettled: 910n, sweepRent: 900n });
    seen("failed", "finalized", 60);
    expect(j.inspect(59)).toMatchObject({ spent: 10n, unsettled: 10n, sweepRent: 0n });
    j.close(); const reopened = w.open();
    expect(reopened.inspect(60)).toMatchObject({ spent: 10n, unsettled: 0n, sweepRent: 0n });
    reserve(reopened, 3, "sweep", { ...sweep, minContextSlot: 60 }); // The pocket's own rent is free again as well.
    reserve(reopened, 4, "general", { rentLamports: "500" })("finalized", "finalized", 60);
    expect(reopened.spent()).toBe(10n + 910n + 510n); // Success keeps its rent charged.
  });
  it("pays for one owner action per pocket and kind at a time, and never leaves one blocked for good", () => {
    const j = limited({}).open(), sweep = { exclusive: "sweep:a" };
    const seen = reserve(j, 1, "sweep", sweep);
    expect(() => reserve(j, 2, "sweep", sweep)).toThrow("still in progress");
    for (const [i, exclusive] of ["revoke:a", "cancel:a", "sweep:b"].entries()) reserve(j, 3 + i, i < 2 ? "owner" : "sweep", { exclusive });
    seen("confirmed", "confirmed", 70); expect(j.landedSlot("sweep:a")).toBe(70); expect(j.landedSlot("sweep:c")).toBe(0);
    expect(() => reserve(j, 2, "sweep", { ...sweep, minContextSlot: 69 })).toThrow("still in progress"); // Simulated without its result.
    reserve(j, 2, "sweep", { ...sweep, minContextSlot: 70 });
    // Nobody can prove what became of the revoke. It cannot land after block 100, so a packet built on that block or a later one has seen the outcome.
    expect(() => reserve(j, 6, "owner", { exclusive: "revoke:a", lastValidBlockHeight: 249 })).toThrow("still in progress");
    reserve(j, 6, "owner", { exclusive: "revoke:a", lastValidBlockHeight: 250 });
    expect(j.inspect(70).unsettled).toBe(60n); // The first one stays charged and reserved until that is proven.
  });
  it("limits how often a pocket's action is paid for in a day, per action", () => {
    const w = limited({ dailyRepeats: 3 }), j = w.open();
    const land = (n: number, work: RelayerWork, exclusive: string) => reserve(j, n, work, { exclusive, minContextSlot: 50 + n })("finalized", "finalized", 50 + n);
    for (const n of [1, 2]) land(n, "sweep", "sweep:a");
    reserve(j, 3, "sweep", { exclusive: "sweep:a", minContextSlot: 53 }); j.expire("3".padStart(64, "0"), 53); // It never landed, so it does not count.
    land(4, "sweep", "sweep:a");
    expect(() => land(5, "sweep", "sweep:a")).toThrow("daily limit for this action on this pocket reached");
    land(5, "owner", "revoke:a"); land(6, "owner", "cancel:a"); land(7, "sweep", "sweep:b");
    w.clock.now += 86_400_000; land(8, "sweep", "sweep:a");
  });
  it("limits the rent one pocket's sweeps may use in a day", () => {
    const j = limited({ sweepRentBudget: 1000n, pocketSweepRent: 300n }).open();
    const sweep = (n: number, pocket: string, rentLamports: string) => reserve(j, n, "sweep", { exclusive: `sweep:${pocket}`, rentLamports, minContextSlot: 50 + n })("finalized", "finalized", 50 + n);
    sweep(1, "a", "200");
    expect(() => sweep(2, "a", "101")).toThrow("daily rent for new home token accounts of this pocket used up");
    sweep(2, "a", "100"); sweep(3, "a", "0"); // Existing home accounts need no rent.
    for (const [i, pocket] of ["b", "c"].entries()) sweep(4 + i, pocket, "300");
    expect(() => sweep(6, "d", "101")).toThrow("relayer daily sweep rent budget exhausted"); // The shared limit still binds everyone.
  });
  it("gives one pocket a fifth of the sweep rent, but room for one full sweep when the budget has it", () => {
    for (const [sweepRentBudget, share] of [[100_000_000n, 20_000_000n], [10_000_000n, 8_200_000n], [5_000_000n, 5_000_000n], [0n, 0n]] as const) {
      expect(limited({ sweepRentBudget }, 100, 200_000_000n).open().limits.pocketSweepRent).toBe(share);
    }
  });
  it("gives snapshots a daily total, and keeps records for revoke and cancel that neither snapshots nor sweeps can use", () => {
    const w = limited({ ownerRecords: 4, dailySnapshots: 3 }, 10), j = w.open();
    for (const n of [1, 2, 3]) reserve(j, n, "snapshot");
    expect(() => reserve(j, 4, "snapshot")).toThrow("relayer daily snapshot limit reached");
    for (const n of [4, 5]) reserve(j, n, "general"); // Other general work goes on.
    for (const n of [6, 7, 8]) reserve(j, n, "sweep"); // Two of the four owner records, and one that general work had left.
    expect(j.inspect(50)).toMatchObject({ records: 8, revokeRecordsHeld: 2, ownerRecordsHeld: 2, snapshots: 3 });
    for (const work of ["sweep", "general"] as const) expect(() => reserve(j, 9, work), work).toThrow("relayer journal capacity exhausted");
    j.close(); const reopened = w.open(); // The shares are part of the records.
    expect(reopened.inspect(50)).toMatchObject({ revokeRecordsHeld: 2, snapshots: 3 });
    for (const n of [9, 10]) reserve(reopened, n, "owner");
    expect(() => reserve(reopened, 11, "owner")).toThrow("relayer journal capacity exhausted");
  });
  it("opens a journal from before these limits and counts its records in the totals", () => {
    // Such records hold a revoke, cancel or sweep as `work: "owner"` with the request's digest as its key, and no part.
    const w = limited({ ownerReserve: 5000n, sweepRentBudget: 1000n, pocketSweepRent: 900n, ownerRecords: 4, dailySnapshots: 1 }), old = w.open();
    reserve(old, 1, "owner", { exclusive: "aa".repeat(32), rentLamports: "600" });
    reserve(old, 2, "owner", { exclusive: "bb".repeat(32), rentLamports: "300" })("failed", "finalized", 50);
    reserve(old, 3, "general"); old.close();
    expect(Object.keys(w.open().get("1".padStart(64, "0"))!).sort()).toEqual(["chargedAt", "digest", "id", "observation", "observedSlot", "packet", "work"]);
    const j = w.open();
    expect(j.inspect(50)).toMatchObject({ records: 3, spent: 630n, sweepRent: 600n, snapshots: 0, revokeRecordsHeld: 0, ownerRecordsHeld: 2 });
    expect(() => reserve(j, 4, "sweep", { exclusive: "sweep:a", rentLamports: "401" })).toThrow("relayer daily sweep rent budget exhausted");
    reserve(j, 4, "sweep", { exclusive: "sweep:a", rentLamports: "400" });
  });
  it("refuses limits that would leave no room for owner actions", () => {
    const w = world(), open = (limits: object) => () => new RelayerJournal(w.path, w.key, w.scope, 100n, Date.now, 10, "active", false, limits).close();
    for (const limits of [{ ownerReserve: 101n }, { ownerReserve: -1n }, { ownerRecords: 11 }, { ownerRecords: 0.5 }, { sweepRentBudget: -1n },
      { ownerReserve: 10n, sweepRentBudget: 10n }, { sweepRentBudget: 10n, pocketSweepRent: 11n }, { pocketSweepRent: -1n }, { dailyRepeats: 0 },
      { dailySnapshots: -1 }]) expect(open(limits), JSON.stringify(limits, (_, v) => typeof v === "bigint" ? v.toString() : v)).toThrow(/limits/);
    expect(open({ ownerReserve: 100n, ownerRecords: 10, sweepRentBudget: 99n })).not.toThrow();
  });
  it("checks every retained record when it opens and refuses a damaged one", async () => {
    const w = world(), j = w.open(); await w.submit(j).submit(id, digest, w.make); await w.submit(j).submit("03".repeat(32), digest, w.make);
    j.close();
    const raw = new DatabaseSync(w.path), row = raw.prepare("SELECT record FROM operations WHERE id=?").get(id)!.record as Uint8Array;
    raw.prepare("UPDATE operations SET record=? WHERE id=?").run(row, "03".repeat(32)); raw.close(); // A valid record under another ID.
    expect(() => w.open()).toThrow();
    const maintenance = RelayerJournal.openForMaintenance(w.path, w.key, w.scope); cleanup.push(() => maintenance.close());
    expect(maintenance.get(id)?.packet).toBeDefined(); // An operator can still read what is intact.
    expect(() => maintenance.inspect(50)).toThrow();
  });
  it("requires a fresh observation ID for snapshots, while canonical retries keep their identity", () => {
    const body = { wallet: "wallet", holding: "holding" };
    expect(() => requestIdentity("/snapshot", body)).toThrow("snapshot requires");
    expect(requestIdentity("/snapshot", { requestIdHex: id, ...body })).toEqual(requestIdentity("/snapshot", { holding: "holding", wallet: "wallet", requestIdHex: id }));
    expect(requestIdentity("/snapshot", { ...body, requestIdHex: digest }).id).not.toBe(id);
  });
});
