/**
 * Chain reads, without an RPC client in the bundle.
 *
 * The SDK reads the genesis hash (to check it is the deployment's chain),
 * the current slot, single accounts (a pocket's revocation epoch, home and
 * pending change; the cluster clock; the registry and census roots; the
 * census fee; the token accounts a sweep names) and, optionally, how long
 * slots take. It never sends a transaction. Pass any object with the methods of `ChainReader`: a short
 * adapter over your existing RPC client, or `jsonRpcChainReader(url)`, which
 * speaks Solana JSON-RPC over `fetch` and adds no dependency.
 *
 * Treat the reader as trusted: owner proofs bind what it reports. A wrong
 * home, epoch or change number makes the program reject the proof. A wrong
 * clock gives a proof that is refused now, or one that becomes valid at a
 * later time than you meant. So a lying RPC can waste or delay an action,
 * never redirect one.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import bs58 from "bs58";
import {
  POCKET_ACCOUNT_SIZE, ROOT_HISTORY_SIZE, TIMELOCK_MIN_SLOTS, TREE_DEPTH, assertSecureUrl, requestJson, type ClusterClock, type Policy,
} from "@ghostlink/common";
import { unboundFetch } from "./transport.js";

/** One entry of `getRecentPerformanceSamples`: how many slots the cluster produced in how many seconds. */
export interface PerformanceSample { numSlots: number; samplePeriodSecs: number }

/** A confirmed account as the SDK needs it. */
export interface ChainAccount {
  /** The owning program, 32 bytes. */
  owner: Uint8Array;
  data: Uint8Array;
  lamports: bigint;
}

/**
 * The SDK's only view of the chain. Every read must be at `confirmed`
 * commitment or stronger, and at or after `minContextSlot` when given.
 */
export interface ChainReader {
  getGenesisHash(): Promise<string>;
  /** The current confirmed slot. */
  getSlot(): Promise<bigint | number>;
  /** The confirmed account at `address` (32 bytes), or null when it does not exist. */
  getAccount(address: Uint8Array, minContextSlot?: bigint): Promise<ChainAccount | null>;
  /** The newest performance samples, at most `limit`. Optional: `GhostLink.slotLengthMs` measures slots with it. */
  getRecentPerformanceSamples?(limit: number): Promise<readonly PerformanceSample[]>;
}

export interface JsonRpcChainReaderOptions {
  /** Default "confirmed". */
  commitment?: "confirmed" | "finalized";
  /** Any fetch, including the browser's unbound `window.fetch`. */
  fetchFn?: typeof fetch;
  /** Longest wait for one answer. Default 10 000 ms. */
  timeoutMs?: number;
}

/**
 * A `ChainReader` over Solana JSON-RPC (`getGenesisHash`, `getSlot`,
 * `getAccountInfo`, `getRecentPerformanceSamples`) using only `fetch`.
 * Works in browsers and Node. `endpoint` must be https, or http on this
 * machine.
 */
export function jsonRpcChainReader(endpoint: string, options: JsonRpcChainReaderOptions = {}): ChainReader {
  assertSecureUrl(endpoint, "RPC endpoint");
  const fetchFn = unboundFetch(options.fetchFn);
  const commitment = options.commitment ?? "confirmed";
  let id = 0;
  const call = async <T>(method: string, params: unknown[]): Promise<T> => {
    const answer = await requestJson(fetchFn, endpoint, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
    }, options.timeoutMs);
    if (!answer.ok) throw new Error(`RPC ${method}: HTTP ${answer.status}`);
    const body = (answer.body ?? {}) as { result?: T; error?: { message?: unknown } };
    if (body.error) throw new Error(`RPC ${method}: ${typeof body.error.message === "string" ? body.error.message : "error"}`);
    if (!("result" in body)) throw new Error(`RPC ${method}: no result`);
    return body.result as T;
  };
  return {
    getGenesisHash: () => call<string>("getGenesisHash", []),
    getSlot: async () => BigInt(await call<number>("getSlot", [{ commitment }])),
    getRecentPerformanceSamples: (limit) => call<PerformanceSample[]>("getRecentPerformanceSamples", [limit]),
    async getAccount(address, minContextSlot) {
      const config: Record<string, unknown> = { encoding: "base64", commitment };
      if (minContextSlot !== undefined) config.minContextSlot = Number(minContextSlot);
      const result = await call<{ value: null | { owner: string; data: [string, string]; lamports: number } }>(
        "getAccountInfo", [bs58.encode(address), config]);
      const value = result?.value;
      if (!value) return null;
      if (!Array.isArray(value.data) || value.data[1] !== "base64" || typeof value.data[0] !== "string") {
        throw new Error("RPC getAccountInfo: unexpected account encoding");
      }
      return { owner: bs58.decode(value.owner), data: base64Bytes(value.data[0]), lamports: BigInt(value.lamports) };
    },
  };
}

function base64Bytes(text: string): Uint8Array {
  const binary = atob(text);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

const TREE_DISCRIMINATOR = sha256(new TextEncoder().encode("account:TreeState")).subarray(0, 8);
/** Discriminator, next index, then one 32-byte node per tree level. */
const TREE_ROOTS_OFFSET = 8 + 8 + 32 * TREE_DEPTH;
/** The roots, a cursor padded to 8 bytes, and the slot each root was written in. */
export const TREE_ACCOUNT_SIZE = TREE_ROOTS_OFFSET + 32 * ROOT_HISTORY_SIZE + 8 + 8 * ROOT_HISTORY_SIZE;

/**
 * The recent roots a registry or census tree account keeps (32 bytes each,
 * unused entries left out). The programs accept proofs against these only.
 * Check the account's owner first (`GhostLink` does).
 */
export function decodeTreeRoots(data: Uint8Array): Uint8Array[] {
  if (!(data instanceof Uint8Array) || data.length !== TREE_ACCOUNT_SIZE || !TREE_DISCRIMINATOR.every((b, i) => data[i] === b)) {
    throw new Error(`not a TreeState account of ${TREE_ACCOUNT_SIZE} bytes`);
  }
  return Array.from({ length: ROOT_HISTORY_SIZE }, (_, i) => data.slice(TREE_ROOTS_OFFSET + 32 * i, TREE_ROOTS_OFFSET + 32 * (i + 1)))
    .filter((root) => root.some((b) => b !== 0));
}

/** A home or policy change, staged behind the pocket's timelock: 24 hours and 216,000 slots, both. */
export type PocketChange = { home: Uint8Array } | { policy: Policy };

/** A staged change. Pass it to `timelockPassed` with `client.clusterClock()` to see whether it can be executed. */
export interface PendingChange {
  /** The change's number in this pocket. A cancel names it, so it can never cancel a later change. */
  id: bigint;
  change: PocketChange;
  /** The change's exact on-chain encoding, which a cancel proof binds. */
  borsh: Uint8Array;
  /** Unix seconds on the cluster clock. The change cannot be executed before this time... */
  executableAt: bigint;
  /** ...nor before this slot. After an outage the time can pass well before the slots do. */
  executableFromSlot: bigint;
  /** The slot it was proposed in. */
  proposedSlot: bigint;
}

/** Fixed entries in the speculative ledger (programs/pocket/src/speculative.rs MAX_POSITIONS). */
export const POCKET_POSITIONS = 8;
/** programs/pocket/src/window.rs: hourly buckets of the cluster clock, the current hour plus the 24 before it. */
export const ROLLING_WINDOW_BUCKETS = 25;
export const ROLLING_WINDOW_BUCKET_SECS = 3_600n;

/** A rolling daily spending window: bucket `b`'s total sits at `amounts[b % 25]`. */
export interface RollingWindowState {
  latestBucket: bigint;
  amounts: bigint[];
}

/** Everything a window counts at the cluster's time, matching RollingWindow::total on chain. */
export function rollingWindowTotal(window: RollingWindowState, clock: Pick<ClusterClock, "unixTimestamp">): bigint {
  const buckets = BigInt(ROLLING_WINDOW_BUCKETS);
  if (window.amounts.length !== ROLLING_WINDOW_BUCKETS) throw new Error("invalid rolling window");
  const amounts = [...window.amounts];
  const bucket = clock.unixTimestamp / ROLLING_WINDOW_BUCKET_SECS;
  if (bucket > window.latestBucket) {
    if (bucket - window.latestBucket >= buckets) amounts.fill(0n);
    else for (let b = window.latestBucket + 1n; b <= bucket; b++) amounts[Number(b % buckets)] = 0n;
  }
  return amounts.reduce((sum, amount) => sum + amount, 0n);
}

/** One open position in an unpriced token tracked by the pocket's speculative ledger. */
export interface SpeculativePosition {
  mint: Uint8Array;
  baseMint: Uint8Array;
  tokenAccount: Uint8Array;
  quantity: bigint;
  costUsdE6: bigint;
}

/** The PocketV4 fields owner software needs. */
export interface PocketState {
  appId: Uint8Array;
  domainHash: Uint8Array;
  /** The recovery home: sweeps go only here. */
  home: Uint8Array;
  sessionKind: number;
  sessionKey: Uint8Array;
  /** Zero after a revoke. */
  sessionExpirySlot: bigint;
  /** Raised by every revoke; session authorizations bind it. */
  authorizationEpoch: bigint;
  policy: Policy;
  pending?: PendingChange;
  /** Priced spending (USD e6) against the daily cap. */
  spending: RollingWindowState;
  /** Every new session must expire after this slot (the replay guard). */
  maxSessionExpirySlot: bigint;
  /** Raised by every sweep a session key signed; the next such signature binds it. */
  sessionSweepNonce: bigint;
  /** How many changes were ever proposed. The next one gets this number as its id, and a propose proof binds it. */
  changeCount: bigint;
  /** Speculative acquisition spending (USD e6) against the daily buy cap. */
  speculativeBuys: RollingWindowState;
  /** Open positions in unpriced tokens; empty ledger entries are omitted. */
  speculativePositions: SpeculativePosition[];
}

/** Discriminator plus PocketV4::INIT_SPACE (programs/pocket). Any other size is a layout this SDK does not know. */
export { POCKET_ACCOUNT_SIZE };
const POCKET_DISCRIMINATOR = sha256(new TextEncoder().encode("account:PocketV4")).subarray(0, 8);
/** Nonce bitmap (256 bytes) plus bump (1 byte). */
const NONCE_BITMAP_AND_BUMP = 256 + 1;

/**
 * Decodes a PocketV4 account. Check that the account is owned by the
 * deployment's pocket program first (`GhostLink.pocketState` does).
 */
export function decodePocketAccount(data: Uint8Array): PocketState {
  if (!(data instanceof Uint8Array) || data.length !== POCKET_ACCOUNT_SIZE ||
    !POCKET_DISCRIMINATOR.every((b, i) => data[i] === b)) {
    throw new Error(`not a PocketV4 account of ${POCKET_ACCOUNT_SIZE} bytes`);
  }
  let off = 8;
  const take = (size: number) => {
    if (off + size > data.length) throw new Error("truncated PocketV4 account");
    const bytes = data.slice(off, off + size);
    off += size;
    return bytes;
  };
  const int = (size: number) => {
    const bytes = take(size);
    let v = 0n;
    for (let i = size - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]!);
    return v;
  };
  const u8 = () => Number(int(1));
  const vec = <T>(read: () => T): T[] => {
    const n = Number(int(4));
    if (n > 8) throw new Error("invalid PocketV4 vector length");
    return Array.from({ length: n }, read);
  };
  const policy = (): Policy => {
    const p: Policy = {
      dailyCapUsdE6: int(8), maxSlippageBps: Number(int(2)), bigActionThresholdUsdE6: int(8), noOracleCapUsdE6: int(8),
      sessionMaxSlots: int(8), maxPriceAgeSecs: Number(int(2)), allowedOutMints: vec(() => take(32)),
      oracleFeeds: vec(() => ({ mint: take(32), feedId: take(32), decimals: u8() })),
    };
    const flag = u8();
    if (flag === 1) {
      p.speculative = { dailyBuyCapUsdE6: int(8), maxCostExposureUsdE6: int(8), maxPositions: u8(), baseMints: vec(() => take(32)) };
    } else if (flag !== 0) throw new Error("invalid PocketV4 speculative flag");
    return p;
  };
  const appId = take(32), domainHash = take(32), home = take(32);
  const sessionKind = u8(), sessionKey = take(33), sessionExpirySlot = int(8), authorizationEpoch = int(8);
  const current = policy();
  let pending: PocketState["pending"];
  const hasPending = u8();
  if (hasPending === 1) {
    const start = off;
    const tag = u8();
    if (tag !== 0 && tag !== 1) throw new Error("invalid PocketV4 change variant");
    const change: PocketChange = tag === 0 ? { home: take(32) } : { policy: policy() };
    const borsh = data.slice(start, off);
    const id = int(8), executableAt = BigInt.asIntN(64, int(8)), proposedSlot = int(8);
    pending = { id, change, borsh, executableAt, executableFromSlot: proposedSlot + TIMELOCK_MIN_SLOTS, proposedSlot };
  } else if (hasPending !== 0) throw new Error("invalid PocketV4 pending flag");
  const rollingWindow = (): RollingWindowState => ({
    latestBucket: int(8),
    amounts: Array.from({ length: ROLLING_WINDOW_BUCKETS }, () => int(8)),
  });
  const spending = rollingWindow();
  take(NONCE_BITMAP_AND_BUMP);
  const maxSessionExpirySlot = int(8);
  int(8); // nonce base
  const sessionSweepNonce = int(8), changeCount = int(8);
  const speculativeBuys = rollingWindow();
  const speculativePositions: SpeculativePosition[] = Array.from({ length: POCKET_POSITIONS }, () => ({
    mint: take(32),
    baseMint: take(32),
    tokenAccount: take(32),
    quantity: int(8),
    costUsdE6: int(8),
  })).filter((p) => p.quantity > 0n);
  return { appId, domainHash, home, sessionKind, sessionKey, sessionExpirySlot, authorizationEpoch, policy: current, pending,
    spending, maxSessionExpirySlot, sessionSweepNonce, changeCount, speculativeBuys, speculativePositions };
}
