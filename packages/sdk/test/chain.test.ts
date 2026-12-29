import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha2.js";
import { POCKET_ACCOUNT_SIZE } from "@ghostlink/common";
import {
  POCKET_POSITIONS,
  ROLLING_WINDOW_BUCKETS,
  ROLLING_WINDOW_BUCKET_SECS,
  decodePocketAccount,
  rollingWindowTotal,
} from "../src/chain.js";

function writeU64(buf: Uint8Array, off: number, value: bigint): number {
  let v = value;
  for (let i = 0; i < 8; i++) {
    buf[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return off + 8;
}

function writeU32(buf: Uint8Array, off: number, value: number): number {
  buf[off] = value & 0xff;
  buf[off + 1] = (value >> 8) & 0xff;
  buf[off + 2] = (value >> 16) & 0xff;
  buf[off + 3] = (value >> 24) & 0xff;
  return off + 4;
}

function writeU16(buf: Uint8Array, off: number, value: number): number {
  buf[off] = value & 0xff;
  buf[off + 1] = (value >> 8) & 0xff;
  return off + 2;
}

function encodeSyntheticPocket(opts: {
  spendingBucket: bigint;
  spendingAmounts: bigint[];
  specBuyBucket: bigint;
  specBuyAmounts: bigint[];
  positions: { mint: Uint8Array; baseMint: Uint8Array; tokenAccount: Uint8Array; quantity: bigint; costUsdE6: bigint }[];
}): Uint8Array {
  const data = new Uint8Array(POCKET_ACCOUNT_SIZE);
  const disc = sha256(new TextEncoder().encode("account:PocketV4")).subarray(0, 8);
  let off = 0;
  data.set(disc, off); off += 8;
  data.fill(1, off, off + 32); off += 32; // appId
  data.fill(2, off, off + 32); off += 32; // domainHash
  data.fill(3, off, off + 32); off += 32; // home
  data[off++] = 0; // sessionKind
  data.fill(4, off, off + 33); off += 33; // sessionKey
  off = writeU64(data, off, 500n); // sessionExpirySlot
  off = writeU64(data, off, 2n); // authorizationEpoch
  off = writeU64(data, off, 100_000_000n); // dailyCapUsdE6
  off = writeU16(data, off, 50); // maxSlippageBps
  off = writeU64(data, off, 25_000_000n); // bigActionThresholdUsdE6
  off = writeU64(data, off, 0n); // noOracleCapUsdE6
  off = writeU64(data, off, 216_000n); // sessionMaxSlots
  off = writeU16(data, off, 90); // maxPriceAgeSecs
  off = writeU32(data, off, 0); // allowedOutMints
  off = writeU32(data, off, 0); // oracleFeeds
  data[off++] = 0; // no speculative policy
  data[off++] = 0; // no pending change
  // spending rolling window
  off = writeU64(data, off, opts.spendingBucket);
  for (let i = 0; i < ROLLING_WINDOW_BUCKETS; i++) off = writeU64(data, off, opts.spendingAmounts[i] ?? 0n);
  off += 256 + 1; // nonceBitmap + bump
  off = writeU64(data, off, 500n); // maxSessionExpirySlot
  off = writeU64(data, off, 0n); // nonceBase
  off = writeU64(data, off, 1n); // sessionSweepNonce
  off = writeU64(data, off, 3n); // changeCount
  // speculativeBuys rolling window
  off = writeU64(data, off, opts.specBuyBucket);
  for (let i = 0; i < ROLLING_WINDOW_BUCKETS; i++) off = writeU64(data, off, opts.specBuyAmounts[i] ?? 0n);
  for (let i = 0; i < POCKET_POSITIONS; i++) {
    const pos = opts.positions[i];
    if (pos) {
      data.set(pos.mint, off); off += 32;
      data.set(pos.baseMint, off); off += 32;
      data.set(pos.tokenAccount, off); off += 32;
      off = writeU64(data, off, pos.quantity);
      off = writeU64(data, off, pos.costUsdE6);
    } else {
      off += 112;
    }
  }
  return data;
}

describe("decodePocketAccount spending window and speculative positions", () => {
  it("decodes rolling spending windows and open speculative positions", () => {
    const spendingAmounts = Array<bigint>(ROLLING_WINDOW_BUCKETS).fill(0n);
    spendingAmounts[10] = 25_000_000n;
    spendingAmounts[11] = 15_000_000n;
    const specBuyAmounts = Array<bigint>(ROLLING_WINDOW_BUCKETS).fill(0n);
    specBuyAmounts[11] = 8_000_000n;
    const mint = new Uint8Array(32).fill(0xaa);
    const baseMint = new Uint8Array(32).fill(0xbb);
    const tokenAccount = new Uint8Array(32).fill(0xcc);

    const encoded = encodeSyntheticPocket({
      spendingBucket: 11n,
      spendingAmounts,
      specBuyBucket: 11n,
      specBuyAmounts,
      positions: [
        { mint, baseMint, tokenAccount, quantity: 123_456n, costUsdE6: 8_000_000n },
        { mint: new Uint8Array(32).fill(0xdd), baseMint, tokenAccount, quantity: 0n, costUsdE6: 0n },
      ],
    });

    const state = decodePocketAccount(encoded);
    expect(state.spending.latestBucket).toBe(11n);
    expect(rollingWindowTotal(state.spending, { unixTimestamp: 11n * ROLLING_WINDOW_BUCKET_SECS })).toBe(40_000_000n);
    // Advancing past bucket 10 expires bucket 10 (at bucket 35 = 10 + 25), leaving only bucket 11.
    expect(rollingWindowTotal(state.spending, { unixTimestamp: 35n * ROLLING_WINDOW_BUCKET_SECS })).toBe(15_000_000n);
    // Advancing a full 25 buckets past latestBucket zeroes the whole window.
    expect(rollingWindowTotal(state.spending, { unixTimestamp: 36n * ROLLING_WINDOW_BUCKET_SECS })).toBe(0n);

    expect(rollingWindowTotal(state.speculativeBuys, { unixTimestamp: 11n * ROLLING_WINDOW_BUCKET_SECS })).toBe(8_000_000n);
    expect(state.speculativePositions).toHaveLength(1);
    expect(state.speculativePositions[0]).toEqual({
      mint,
      baseMint,
      tokenAccount,
      quantity: 123_456n,
      costUsdE6: 8_000_000n,
    });
  });
});
