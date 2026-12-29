// scripts/inspect-pocket.mjs: read-only pocket inspection over loopback JSON-RPC.
// Needs built @ghostlink/common and @ghostlink/sdk. Nothing here leaves the machine.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "../..");
const common = await import(pathToFileURL(join(ROOT, "packages/common/dist/index.js")).href);
const sdk = await import(pathToFileURL(join(ROOT, "packages/sdk/dist/index.js")).href);

const SYSVAR_CLOCK = common.SYSVAR_CLOCK_ID;
const SYSVAR_OWNER = "Sysvar1111111111111111111111111111111111111";
const POCKET_PROGRAM = common.LOCALNET_DEPLOYMENT.pocketProgram;
const OTHER_PROGRAM = common.toBase58(new Uint8Array(32).fill(0x99));
const GENESIS_HASH = common.toBase58(new Uint8Array(32).fill(0x11));

function writeU64(buf, off, value) {
  let v = BigInt(value);
  for (let i = 0; i < 8; i++) {
    buf[off + i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return off + 8;
}

function writeU32(buf, off, value) {
  buf[off] = value & 0xff;
  buf[off + 1] = (value >> 8) & 0xff;
  buf[off + 2] = (value >> 16) & 0xff;
  buf[off + 3] = (value >> 24) & 0xff;
  return off + 4;
}

function writeU16(buf, off, value) {
  buf[off] = value & 0xff;
  buf[off + 1] = (value >> 8) & 0xff;
  return off + 2;
}

function encodeClock(slot, unixTimestamp) {
  const data = new Uint8Array(40);
  writeU64(data, 0, slot);
  writeU64(data, 32, BigInt.asUintN(64, unixTimestamp));
  return data;
}

function encodePocket({
  homeBytes,
  sessionExpirySlot,
  dailyCapUsdE6 = 200_000_000n,
  bigActionThresholdUsdE6 = 50_000_000n,
  noOracleCapUsdE6 = 20_000_000n,
  maxSlippageBps = 75,
  maxPriceAgeSecs = 90,
  allowedOutMints = [],
  pending = null,
  spendingBucket = 0n,
  spendingAmount = 0n,
  positions = [],
}) {
  const data = new Uint8Array(common.POCKET_ACCOUNT_SIZE);
  const disc = createHash("sha256").update("account:PocketV4").digest().subarray(0, 8);
  let off = 0;
  data.set(disc, off); off += 8;
  data.fill(1, off, off + 32); off += 32; // appId
  data.fill(2, off, off + 32); off += 32; // domainHash
  data.set(homeBytes, off); off += 32; // home
  data[off++] = 0; // sessionKind
  data.fill(4, off, off + 33); off += 33; // sessionKey
  off = writeU64(data, off, sessionExpirySlot);
  off = writeU64(data, off, 1n); // authorizationEpoch
  off = writeU64(data, off, dailyCapUsdE6);
  off = writeU16(data, off, maxSlippageBps);
  off = writeU64(data, off, bigActionThresholdUsdE6);
  off = writeU64(data, off, noOracleCapUsdE6);
  off = writeU64(data, off, 216_000n); // sessionMaxSlots
  off = writeU16(data, off, maxPriceAgeSecs);
  off = writeU32(data, off, allowedOutMints.length);
  for (const mint of allowedOutMints) { data.set(mint, off); off += 32; }
  off = writeU32(data, off, 0); // oracleFeeds
  data[off++] = 0; // speculative policy disabled
  if (pending) {
    data[off++] = 1;
    data[off++] = 0; // Home variant
    data.set(pending.newHome, off); off += 32;
    off = writeU64(data, off, pending.id);
    off = writeU64(data, off, BigInt.asUintN(64, pending.executableAt));
    off = writeU64(data, off, pending.proposedSlot);
  } else {
    data[off++] = 0;
  }
  // spending window
  off = writeU64(data, off, spendingBucket);
  const bucketIdx = Number(spendingBucket % BigInt(sdk.ROLLING_WINDOW_BUCKETS));
  for (let i = 0; i < sdk.ROLLING_WINDOW_BUCKETS; i++) {
    off = writeU64(data, off, i === bucketIdx ? spendingAmount : 0n);
  }
  off += 256 + 1; // nonceBitmap + bump
  off = writeU64(data, off, sessionExpirySlot);
  off = writeU64(data, off, 0n); // nonceBase
  off = writeU64(data, off, 0n); // sessionSweepNonce
  off = writeU64(data, off, pending ? 1n : 0n); // changeCount
  // speculativeBuys window
  off = writeU64(data, off, 0n);
  for (let i = 0; i < sdk.ROLLING_WINDOW_BUCKETS; i++) off = writeU64(data, off, 0n);
  for (let i = 0; i < sdk.POCKET_POSITIONS; i++) {
    const pos = positions[i];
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

const accounts = new Map();
let rpcServer, rpcUrl;

const runInspect = (args) => new Promise((resolve) => {
  const child = spawn(process.execPath, [join(ROOT, "scripts/inspect-pocket.mjs"), ...args]);
  let stdout = "", stderr = "";
  child.stdout.on("data", (d) => { stdout += d; });
  child.stderr.on("data", (d) => { stderr += d; });
  child.on("close", (status) => resolve({ status, stdout, stderr }));
});

const CLOCK_SLOT = 10_000n;
const CLOCK_UNIX = 1_700_000_000n;
const CLOCK_BUCKET = CLOCK_UNIX / sdk.ROLLING_WINDOW_BUCKET_SECS;

const ACTIVE_POCKET = common.toBase58(new Uint8Array(32).fill(0x21));
const IDLE_POCKET = common.toBase58(new Uint8Array(32).fill(0x22));
const OTHER_DEP_POCKET = common.toBase58(new Uint8Array(32).fill(0x23));
const MISSING_ADDR = common.toBase58(new Uint8Array(32).fill(0x24));
const HOME_BYTES = new Uint8Array(32).fill(0x31);
const NEW_HOME_BYTES = new Uint8Array(32).fill(0x32);
const ALLOWED_MINT = new Uint8Array(32).fill(0x41);
const POS_MINT = new Uint8Array(32).fill(0x51);
const POS_BASE = new Uint8Array(32).fill(0x52);
const POS_ATA = new Uint8Array(32).fill(0x53);

before(async () => {
  accounts.set(SYSVAR_CLOCK, { owner: SYSVAR_OWNER, data: encodeClock(CLOCK_SLOT, CLOCK_UNIX), lamports: 1 });
  accounts.set(ACTIVE_POCKET, {
    owner: POCKET_PROGRAM,
    data: encodePocket({
      homeBytes: HOME_BYTES,
      sessionExpirySlot: CLOCK_SLOT + 18_000n,
      allowedOutMints: [ALLOWED_MINT],
      spendingBucket: CLOCK_BUCKET,
      spendingAmount: 45_500_000n,
      pending: {
        id: 0n,
        newHome: NEW_HOME_BYTES,
        executableAt: CLOCK_UNIX + 86_400n,
        proposedSlot: CLOCK_SLOT,
      },
      positions: [{
        mint: POS_MINT,
        baseMint: POS_BASE,
        tokenAccount: POS_ATA,
        quantity: 9_876_543n,
        costUsdE6: 12_250_000n,
      }],
    }),
    lamports: 10_000_000,
  });
  accounts.set(IDLE_POCKET, {
    owner: POCKET_PROGRAM,
    data: encodePocket({ homeBytes: HOME_BYTES, sessionExpirySlot: 0n }),
    lamports: 10_000_000,
  });
  accounts.set(OTHER_DEP_POCKET, {
    owner: OTHER_PROGRAM,
    data: encodePocket({ homeBytes: HOME_BYTES, sessionExpirySlot: 0n }),
    lamports: 10_000_000,
  });

  rpcServer = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const call = JSON.parse(raw);
    const reply = (result) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: call.id, result }));
    };
    if (call.method === "getGenesisHash") return reply(GENESIS_HASH);
    if (call.method === "getSlot") return reply(Number(CLOCK_SLOT));
    if (call.method === "getRecentPerformanceSamples") return reply([{ numSlots: 150, samplePeriodSecs: 60 }]);
    if (call.method === "getAccountInfo") {
      const addr = call.params[0];
      const acc = accounts.get(addr);
      if (!acc) return reply({ context: { slot: Number(CLOCK_SLOT) }, value: null });
      return reply({
        context: { slot: Number(CLOCK_SLOT) },
        value: { owner: acc.owner, data: [Buffer.from(acc.data).toString("base64"), "base64"], lamports: acc.lamports },
      });
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: call.id, error: { code: -32601, message: "unsupported" } }));
  });
  await new Promise((resolve) => rpcServer.listen(0, "127.0.0.1", resolve));
  rpcUrl = `http://127.0.0.1:${rpcServer.address().port}`;
});

after(async () => {
  rpcServer.closeAllConnections();
  await new Promise((resolve) => rpcServer.close(resolve));
});

test("prints a pocket with an active session, spending usage, staged change and unpriced position", async () => {
  const plain = await runInspect([ACTIVE_POCKET, "--url", rpcUrl]);
  assert.equal(plain.status, 0, plain.stderr);
  assert.match(plain.stdout, new RegExp(`Home:\\s+${common.toBase58(HOME_BYTES)}`));
  assert.match(plain.stdout, /Session: running, about 2 hours left \(until slot 28000\)/);
  assert.match(plain.stdout, /Per day:\s+\$200\.00 \(\$45\.50 used now, \$154\.50 left\)/);
  assert.match(plain.stdout, /Slippage:\s+up to 0\.75% \(75 bps\)/);
  assert.match(plain.stdout, /Price age:\s+at most 90 seconds/);
  assert.match(plain.stdout, new RegExp(`Allowed buys:\\s+${common.toBase58(ALLOWED_MINT)}`));
  assert.match(plain.stdout, new RegExp(`Staged change \\(#0\\): new home ${common.toBase58(NEW_HOME_BYTES)} — waiting for timelock`));
  assert.match(plain.stdout, /Time wait: not before .* UTC \(waiting\)/);
  assert.match(plain.stdout, /Slot wait: not before slot 226000 \(waiting\)/);
  assert.match(plain.stdout, new RegExp(`mint ${common.toBase58(POS_MINT)}: quantity 9876543, cost \\$12\\.25`));

  const jsonRun = await runInspect([ACTIVE_POCKET, "--url", rpcUrl, "--json"]);
  assert.equal(jsonRun.status, 0, jsonRun.stderr);
  const parsed = JSON.parse(jsonRun.stdout);
  assert.equal(parsed.home, common.toBase58(HOME_BYTES));
  assert.equal(parsed.session.status, "running");
  assert.equal(parsed.limits.dailyUsedUsdE6, "45500000");
  assert.equal(parsed.pendingChange.executableFromSlot, "226000");
  assert.equal(parsed.pendingChange.readyToExecute, false);
  assert.equal(parsed.unpricedPositions.length, 1);
  assert.equal(parsed.unpricedPositions[0].mint, common.toBase58(POS_MINT));
});

test("prints a pocket without a session, staged change or unpriced positions", async () => {
  const plain = await runInspect([IDLE_POCKET, "--url", rpcUrl]);
  assert.equal(plain.status, 0, plain.stderr);
  assert.match(plain.stdout, /Session: none \(ended, or never opened\)/);
  assert.match(plain.stdout, /Allowed buys:\s+any token/);
  assert.match(plain.stdout, /Staged change: none/);
  assert.match(plain.stdout, /Unpriced positions: none/);

  const jsonRun = await runInspect([IDLE_POCKET, "--url", rpcUrl, "--json"]);
  assert.equal(jsonRun.status, 0, jsonRun.stderr);
  const parsed = JSON.parse(jsonRun.stdout);
  assert.equal(parsed.session.status, "none");
  assert.equal(parsed.pendingChange, null);
  assert.deepEqual(parsed.unpricedPositions, []);
});

test("gives one clear sentence and non-zero exit for non-pocket, wrong-deployment, and unreachable RPC", async () => {
  const notPocket = await runInspect([MISSING_ADDR, "--url", rpcUrl]);
  assert.notEqual(notPocket.status, 0);
  assert.match(notPocket.stderr.trim(), /^inspect-pocket: .+ is not a pocket account on this deployment\.$/);

  const wrongDep = await runInspect([OTHER_DEP_POCKET, "--url", rpcUrl]);
  assert.notEqual(wrongDep.status, 0);
  assert.match(wrongDep.stderr.trim(), /^inspect-pocket: .+ belongs to another deployment \(not pocket program .+\)\.$/);

  // Bind an ephemeral port and close it immediately so the RPC refuses connections.
  const closed = createServer();
  await new Promise((resolve) => closed.listen(0, "127.0.0.1", resolve));
  const deadUrl = `http://127.0.0.1:${closed.address().port}`;
  await new Promise((resolve) => closed.close(resolve));

  const unreachable = await runInspect([ACTIVE_POCKET, "--url", deadUrl]);
  assert.notEqual(unreachable.status, 0);
  assert.match(unreachable.stderr.trim(), /^inspect-pocket: could not reach RPC at http:\/\/127\.0\.0\.1:\d+\.$/);
});
