#!/usr/bin/env node
/**
 * Read-only pocket inspector. Prints what a pocket allows on chain in plain
 * words (or as JSON with --json). Never needs a key and never sends a
 * transaction.
 *
 *   node scripts/inspect-pocket.mjs <pocket address> --url <rpc> [--deployment <manifest.json>] [--json]
 *
 * Requires built @ghostlink/common and @ghostlink/sdk.
 */
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function fail(message) {
  console.error(`inspect-pocket: ${message}`);
  process.exit(1);
}

let common, sdk;
try {
  common = await import(pathToFileURL(join(ROOT, "packages/common/dist/index.js")).href);
} catch {
  fail("build @ghostlink/common first: pnpm --filter @ghostlink/common build.");
}
try {
  sdk = await import(pathToFileURL(join(ROOT, "packages/sdk/dist/index.js")).href);
} catch {
  fail("build @ghostlink/sdk first: pnpm --filter @ghostlink/sdk build.");
}

const USAGE = "usage: node scripts/inspect-pocket.mjs <pocket address> --url <rpc> [--deployment <manifest.json>] [--json]";

function parseArgs(argv) {
  const positional = [];
  let url, deploymentPath, json = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      console.log(USAGE);
      process.exit(0);
    }
    if (arg === "--json") { json = true; continue; }
    if (arg === "--url" || arg === "--deployment") {
      if (i + 1 >= argv.length) fail(`missing value for ${arg}.`);
      const value = argv[++i];
      if (arg === "--url") url = value;
      else deploymentPath = value;
      continue;
    }
    if (arg.startsWith("--")) fail(`unknown option ${arg}.`);
    positional.push(arg);
  }
  if (positional.length !== 1 || !url) fail(`${USAGE}.`);
  return { addressText: positional[0], url, deploymentPath, json };
}

function loadDeployment(deploymentPath) {
  if (deploymentPath === undefined) return common.LOCALNET_DEPLOYMENT;
  let raw;
  try { raw = JSON.parse(readFileSync(deploymentPath, "utf8")); }
  catch { fail(`cannot read deployment manifest ${deploymentPath} as JSON.`); }
  try { return common.parseDeployment(raw); }
  catch (error) { fail(`invalid deployment manifest ${deploymentPath}: ${error.message}.`); }
}

function formatUsdE6(amount) {
  const whole = amount / 1_000_000n;
  const frac = (amount % 1_000_000n).toString().padStart(6, "0").replace(/0+$/, "");
  const padded = frac.length < 2 ? frac.padEnd(2, "0") : frac;
  return `$${whole.toLocaleString("en-US")}.${padded}`;
}

function formatBps(bps) {
  const pct = (bps / 100).toFixed(2);
  return `${pct}% (${bps} bps)`;
}

function formatDurationMs(ms) {
  const totalSecs = Math.max(0, Math.round(ms / 1_000));
  if (totalSecs < 60) return `${totalSecs} second${totalSecs === 1 ? "" : "s"}`;
  const totalMins = Math.round(totalSecs / 60);
  if (totalMins < 60) return `about ${totalMins} minute${totalMins === 1 ? "" : "s"}`;
  const hours = Math.floor(totalMins / 60);
  const mins = totalMins % 60;
  if (hours < 24) return mins > 0 ? `about ${hours}h ${mins}m` : `about ${hours} hour${hours === 1 ? "" : "s"}`;
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `about ${days}d ${remHours}h` : `about ${days} day${days === 1 ? "" : "s"}`;
}

function formatUtc(unixSeconds) {
  return new Date(Number(unixSeconds) * 1_000).toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

function buildReport(addressText, manifest, state, clock, slotMs) {
  const sessionLeftSlots = state.sessionExpirySlot > clock.slot ? state.sessionExpirySlot - clock.slot : 0n;
  const sessionStatus = state.sessionExpirySlot === 0n
    ? "none"
    : sessionLeftSlots > 0n ? "running" : "expired";
  const sessionRemainingMs = sessionStatus === "running" ? Math.round(Number(sessionLeftSlots) * slotMs) : 0;

  const dailyUsedUsdE6 = sdk.rollingWindowTotal(state.spending, clock);
  const dailyRemainingUsdE6 = state.policy.dailyCapUsdE6 > dailyUsedUsdE6
    ? state.policy.dailyCapUsdE6 - dailyUsedUsdE6 : 0n;

  const speculative = state.policy.speculative
    ? {
        dailyBuyCapUsdE6: state.policy.speculative.dailyBuyCapUsdE6.toString(),
        dailyBuyUsedUsdE6: sdk.rollingWindowTotal(state.speculativeBuys, clock).toString(),
        maxCostExposureUsdE6: state.policy.speculative.maxCostExposureUsdE6.toString(),
        maxPositions: state.policy.speculative.maxPositions,
        baseMints: state.policy.speculative.baseMints.map((m) => common.toBase58(m)),
      }
    : null;

  const pending = state.pending
    ? {
        id: state.pending.id.toString(),
        kind: "home" in state.pending.change ? "home" : "policy",
        ...("home" in state.pending.change ? { newHome: common.toBase58(state.pending.change.home) } : {}),
        executableAt: state.pending.executableAt.toString(),
        executableAtUtc: formatUtc(state.pending.executableAt),
        executableFromSlot: state.pending.executableFromSlot.toString(),
        proposedSlot: state.pending.proposedSlot.toString(),
        timeWaitPassed: clock.unixTimestamp >= state.pending.executableAt,
        slotWaitPassed: clock.slot >= state.pending.executableFromSlot,
        readyToExecute: common.timelockPassed(state.pending, clock),
      }
    : null;

  const positions = state.speculativePositions.map((p) => ({
    mint: common.toBase58(p.mint),
    baseMint: common.toBase58(p.baseMint),
    tokenAccount: common.toBase58(p.tokenAccount),
    quantity: p.quantity.toString(),
    costUsdE6: p.costUsdE6.toString(),
  }));

  return {
    pocket: addressText,
    cluster: manifest.cluster,
    pocketProgram: manifest.pocketProgram,
    home: common.toBase58(state.home),
    clock: {
      slot: clock.slot.toString(),
      unixTimestamp: clock.unixTimestamp.toString(),
      slotLengthMs: Math.round(slotMs),
    },
    session: {
      status: sessionStatus,
      expirySlot: state.sessionExpirySlot.toString(),
      remainingSlots: sessionLeftSlots.toString(),
      remainingMs: sessionRemainingMs,
      authorizationEpoch: state.authorizationEpoch.toString(),
    },
    limits: {
      dailyCapUsdE6: state.policy.dailyCapUsdE6.toString(),
      dailyUsedUsdE6: dailyUsedUsdE6.toString(),
      dailyRemainingUsdE6: dailyRemainingUsdE6.toString(),
      bigActionThresholdUsdE6: state.policy.bigActionThresholdUsdE6.toString(),
      noOracleCapUsdE6: state.policy.noOracleCapUsdE6.toString(),
      maxSlippageBps: state.policy.maxSlippageBps,
      maxPriceAgeSecs: state.policy.maxPriceAgeSecs,
      sessionMaxSlots: state.policy.sessionMaxSlots.toString(),
      allowedOutMints: state.policy.allowedOutMints.map((m) => common.toBase58(m)),
      speculative,
    },
    pendingChange: pending,
    unpricedPositions: positions,
  };
}

function formatPlain(report) {
  const lines = [];
  lines.push(`Pocket: ${report.pocket} (${report.cluster})`);
  lines.push(`Home:   ${report.home}`);

  if (report.session.status === "none") {
    lines.push("Session: none (ended, or never opened)");
  } else if (report.session.status === "running") {
    lines.push(`Session: running, ${formatDurationMs(report.session.remainingMs)} left (until slot ${report.session.expirySlot})`);
  } else {
    lines.push(`Session: over (expired at slot ${report.session.expirySlot})`);
  }

  const lim = report.limits;
  lines.push("Limits:");
  lines.push(`  Per day:       ${formatUsdE6(BigInt(lim.dailyCapUsdE6))} (${formatUsdE6(BigInt(lim.dailyUsedUsdE6))} used now, ${formatUsdE6(BigInt(lim.dailyRemainingUsdE6))} left)`);
  lines.push(`  Per trade:     unpriced cap ${formatUsdE6(BigInt(lim.noOracleCapUsdE6))}; large-fill alert at ${formatUsdE6(BigInt(lim.bigActionThresholdUsdE6))}`);
  lines.push(`  Slippage:      up to ${formatBps(lim.maxSlippageBps)}`);
  lines.push(`  Price age:     at most ${lim.maxPriceAgeSecs} seconds`);
  lines.push(`  Allowed buys:  ${lim.allowedOutMints.length === 0 ? "any token" : lim.allowedOutMints.join(", ")}`);
  if (lim.speculative) {
    lines.push(
      `  Speculative:   daily buy cap ${formatUsdE6(BigInt(lim.speculative.dailyBuyCapUsdE6))} ` +
      `(${formatUsdE6(BigInt(lim.speculative.dailyBuyUsedUsdE6))} used now), ` +
      `max exposure ${formatUsdE6(BigInt(lim.speculative.maxCostExposureUsdE6))}, ` +
      `up to ${lim.speculative.maxPositions} position${lim.speculative.maxPositions === 1 ? "" : "s"}`,
    );
  }

  if (!report.pendingChange) {
    lines.push("Staged change: none");
  } else {
    const p = report.pendingChange;
    const what = p.kind === "home" ? `new home ${p.newHome}` : "new limits";
    const status = p.readyToExecute ? "ready to execute" : "waiting for timelock";
    lines.push(`Staged change (#${p.id}): ${what} — ${status}`);
    lines.push(`  Time wait: not before ${p.executableAtUtc} (${p.timeWaitPassed ? "passed" : "waiting"})`);
    lines.push(`  Slot wait: not before slot ${p.executableFromSlot} (${p.slotWaitPassed ? "passed" : "waiting"})`);
  }

  if (report.unpricedPositions.length === 0) {
    lines.push("Unpriced positions: none");
  } else {
    lines.push(`Unpriced positions (${report.unpricedPositions.length}):`);
    for (const pos of report.unpricedPositions) {
      lines.push(`  - mint ${pos.mint}: quantity ${pos.quantity}, cost ${formatUsdE6(BigInt(pos.costUsdE6))} (account ${pos.tokenAccount})`);
    }
  }
  return lines.join("\n");
}

function classifyError(error, addressText, url, manifest) {
  const message = error instanceof Error ? error.message : String(error);
  if (/not owned by the deployment's pocket program/i.test(message)) {
    return `${addressText} belongs to another deployment (not pocket program ${manifest.pocketProgram}).`;
  }
  if (/genesis/i.test(message)) {
    return `the RPC at ${url} serves a different chain than the deployment manifest.`;
  }
  if (/not a PocketV4 account|truncated PocketV4|invalid PocketV4/i.test(message)) {
    return `${addressText} is not a pocket account on this deployment.`;
  }
  if (/RPC |fetch failed|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|ECONNRESET|AbortError|TimeoutError|timed out|network/i.test(message)) {
    return `could not reach RPC at ${url}.`;
  }
  return `${message}.`;
}

async function main() {
  const { addressText, url, deploymentPath, json } = parseArgs(process.argv.slice(2));
  const manifest = loadDeployment(deploymentPath);

  let address;
  try {
    address = common.pk(addressText);
    if (address.length !== 32) throw new Error("invalid length");
  } catch {
    fail(`${addressText} is not a valid pocket address.`);
  }

  let chain;
  try {
    chain = sdk.jsonRpcChainReader(url, { timeoutMs: 5_000 });
  } catch (error) {
    fail(error instanceof Error ? `${error.message}.` : "invalid RPC URL.");
  }

  try {
    const client = await sdk.GhostLink.init({
      cluster: manifest.cluster,
      ...(deploymentPath !== undefined ? { deployment: manifest } : {}),
      chain,
    });
    const state = await client.pocketState(address);
    if (!state) {
      fail(`${addressText} is not a pocket account on this deployment.`);
    }
    const [clock, slotMs] = await Promise.all([
      client.clusterClock(),
      client.slotLengthMs().catch(() => common.SLOT_MS_ESTIMATE),
    ]);
    const report = buildReport(addressText, manifest, state, clock, slotMs);
    console.log(json ? JSON.stringify(report, null, 2) : formatPlain(report));
  } catch (error) {
    fail(classifyError(error, addressText, url, manifest));
  }
}

await main();
