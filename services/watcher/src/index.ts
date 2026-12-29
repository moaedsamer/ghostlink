/**
 * The watcher / notifier / timelock crank.
 *
 * In plain language: the one thing an attacker with a stolen secret must
 * do loudly is propose a home-address change, because it waits 24 hours
 * and 216,000 slots.
 * This service watches for those proposals, for every session opened on a
 * pocket and for unusually large fills, and forwards them to a configured receiver. Timely owner delivery still
 * depends on that receiver and service availability. Given
 * a keypair, it also cranks `execute_change` once both of a proposal's
 * waits are over, so a user who holds no SOL can still have their own
 * change applied (the instruction is permissionless; authorization
 * happened at propose time).
 *
 * Every alert is saved with the progress that produced it and is retried
 * until the receiver accepts it. Each has its own retries: one that is refused
 * holds back no other, not even for its own pocket. Only a full outbox gives an
 * alert up, after a day of refusals, and writes it to the log.
 *
 * Environment:
 *   RPC_URL (default http://127.0.0.1:8899)
 *   RPC_ENDPOINTS_PATH — private approved endpoint file; overrides RPC_URL
 *   WATCHER_GENESIS_HASH — independently approved chain identity (required by entry point)
 *   NOTIFY_WEBHOOK — optional URL that receives JSON notifications
 *   NOTIFY_WEBHOOK_SECRET — optional HMAC-SHA256 signing secret (at least 32 bytes) for webhook requests
 *   LARGE_FILL_USD_E6 — threshold for large-fill alerts (default $100)
 *   GHOSTLINK_WATCHER_KEYPAIR — optional fee payer; enables the crank
 *   WATCHER_STATE_PATH / WATCHER_STATE_KEY_PATH — durable scoped queue and raw 32-byte encryption key (required)
 *   WATCHER_STATE_ID — independently pinned encrypted observation-state identity
 *   WATCHER_POLL_MS — polling interval, 100..30000 (default 5000)
 *   WATCHER_JOURNAL_PATH / WATCHER_JOURNAL_KEY_PATH — required for funded execution
 *   WATCHER_JOURNAL_ID — independently pinned encrypted crank-journal identity (funded mode)
 *   WATCHER_TOTAL_BUDGET_LAMPORTS — explicit cumulative fee cap, never reset by restart
 *   WATCHER_MAX_FEE_LAMPORTS — per-packet cap (default 20000)
 *   WATCHER_LOG_OVERRIDES_PATH — optional JSON file of complete logs for transactions no provider returns whole
 */
import "./preflight.js"; // First: reports a bad GHOSTLINK_DEPLOYMENT before service-kit loads it.
import { createHash, createHmac, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { Connection, Keypair, PublicKey, type ConfirmedSignatureInfo } from "@solana/web3.js";
import { TIMELOCK_MIN_SLOTS, timelockPassed, type ClusterClock } from "@ghostlink/common";
import { DEFAULT_PAGE_SIZE, DEPLOYMENT, FailedReads, POCKET, PageSize, RequestPace, UnreadableTransactionError, parseLogOverrides, readClusterClock, type GhostLinkEvent, type TransactionReader } from "@ghostlink/service-kit";
import {
  HISTORY_READER, StartupError, checkDeploymentGenesis, describeStartupFailure, integerVariable, listen, openRpc, openState, paceVariable, portVariable, probeRpc,
  readKeypair, readStorageKey, requireGenesis, requirePin, requireVariable,
} from "@ghostlink/service-kit/startup";
import { isOversized } from "@ghostlink/service-kit/rpc";
import { CrankJournal } from "./journal.js";
import { DurableCranker, proposalId } from "./crank.js";
import { GIVE_UP_AFTER_MS, OUTBOX_CAPACITY, WatcherState, type PendingChange, type QueuedAlert, type Step } from "./state.js";
import { observeTransaction, placed, type PocketObservation } from "./logs.js";
export { CrankJournal, DurableCranker, WatcherState };

export interface Notifier {
  notify(subject: string, body: Record<string, unknown>): Promise<void>;
}

export class ConsoleNotifier implements Notifier {
  async notify(subject: string, body: Record<string, unknown>): Promise<void> {
    console.log(`[notify] ${subject}:`, JSON.stringify(body));
  }
}

export const MIN_WEBHOOK_SECRET_BYTES = 32;

export interface WebhookNotifierOptions {
  /** Shared HMAC-SHA256 signing secret (at least 32 bytes). */
  secret?: string;
  /** Clock returning unix seconds for `X-GhostLink-Timestamp` (defaults to current time). */
  now?: () => number;
}

/** Signs `${timestamp}.${payload}` with HMAC-SHA256 and formats the `v1=<hex>` header value. */
export function signWebhookPayload(secret: string | Uint8Array, timestamp: string, payload: string): string {
  return `v1=${createHmac("sha256", secret).update(`${timestamp}.${payload}`).digest("hex")}`;
}

export class WebhookNotifier implements Notifier {
  private readonly secret?: Buffer;
  private readonly now: () => number;

  constructor(
    private readonly url: string,
    private readonly fetchFn: typeof fetch = fetch,
    options: WebhookNotifierOptions = {},
  ) {
    let endpoint: URL;
    try { endpoint = new URL(url); } catch { throw new Error("invalid notification endpoint"); }
    if (endpoint.username || endpoint.password || endpoint.hash || (endpoint.protocol !== "https:" &&
      !(endpoint.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname)))) {
      throw new Error("notification endpoint requires HTTPS or loopback HTTP without userinfo or fragments");
    }
    if (options.secret !== undefined) {
      const secretBytes = Buffer.from(options.secret, "utf8");
      if (secretBytes.length < MIN_WEBHOOK_SECRET_BYTES) {
        throw new Error(`webhook signing secret must be at least ${MIN_WEBHOOK_SECRET_BYTES} bytes`);
      }
      this.secret = secretBytes;
    }
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
  }

  async notify(subject: string, body: Record<string, unknown>): Promise<void> {
    const payload = JSON.stringify({ ...body, subject });
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (typeof body.eventId === "string" && body.eventId.length > 0) {
      headers["X-GhostLink-Delivery"] = body.eventId;
    }
    if (this.secret) {
      const timestamp = String(this.now());
      headers["X-GhostLink-Timestamp"] = timestamp;
      headers["X-GhostLink-Signature"] = signWebhookPayload(this.secret, timestamp, payload);
    }
    try {
      const res = await this.fetchFn(this.url, {
        method: "POST",
        headers,
        body: payload,
        signal: AbortSignal.timeout(15_000),
        redirect: "error",
      });
      await res.body?.cancel(); // Only the status is used; never retain an unbounded streaming reply.
      if (!res.ok) throw new Error();
    } catch { throw new Error("notification delivery failed"); }
  }
}

/** Alerts for one transaction. Facts read from an instruction stand in for an event whose log line is missing. */
export function eventsToNotifications(
  events: PocketObservation[],
  largeFillUsdE6: bigint,
): { subject: string; body: Record<string, unknown> }[] {
  const out: { subject: string; body: Record<string, unknown> }[] = [];
  for (const event of events) {
    if (event.kind === "SessionOpened") {
      out.push({
        subject: "Session opened on your pocket",
        body: {
          pocket: event.pocket,
          sessionExpirySlot: event.sessionExpirySlot.toString(),
          ...("created" in event ? { created: event.created } : {}), // The pocket's first session creates the pocket itself.
          hint: "If this was not you, revoke the session or sweep home now.",
        },
      });
    }
    if (event.kind === "ChangeExecuted") {
      out.push({ subject: "Pocket change executed after its timelock", body: { pocket: event.pocket } });
    }
    if (event.kind === "ChangeProposed") {
      out.push({
        subject: "Pocket change proposed — executable only after its timelock",
        body: {
          pocket: event.pocket,
          ...(event.changeId === undefined || event.executableAt === undefined ? {} : { changeId: event.changeId.toString(), executableAt: event.executableAt.toString() }),
          executableFromSlot: (event.proposedSlot + TIMELOCK_MIN_SLOTS).toString(),
          hint: event.executableAt === undefined ?
            "If this was not you, look for a newer change on the pocket and sweep home now. The transaction's log was cut short and the pocket no longer holds this change, so its id and time could not be read." :
            "If this was not you, cancel it or sweep home now. It can be executed once both waits are over: executableAt, in unix seconds, and executableFromSlot.",
        },
      });
    }
    if (event.kind === "Filled" && !("inValueUsdE6" in event)) {
      out.push({ subject: "Fill of unknown value on your pocket", body: { pocket: event.pocket, inMint: event.inMint, inMax: event.inMax.toString(),
        outMint: event.outMint, hint: "The transaction's log was cut short, so the value of this fill could not be read. Check it." } });
    } else if (event.kind === "Filled" && event.inValueUsdE6 >= largeFillUsdE6) {
      out.push({
        subject: "Large fill on your pocket",
        body: {
          pocket: event.pocket,
          inMint: event.inMint,
          usdE6: event.inValueUsdE6.toString(),
          mode: event.mode,
          releasedCostUsdE6: event.releasedCostUsdE6.toString(),
        },
      });
    }
  }
  return out;
}

/** Proposals whose waits the crank is sitting out: a pocket holds one at a time, and each has its own change id. */
export class PendingChanges {
  private readonly changes = new Map<string, PendingChange>();

  /** Tracks proposals; forgets on execution or cancellation. */
  observe(events: PocketObservation[]): void {
    for (const event of events) {
      if (event.kind === "ChangeProposed" && event.changeId !== undefined && event.executableAt !== undefined) {
        this.changes.set(event.pocket, { pocket: event.pocket, changeId: event.changeId.toString(), executableAt: event.executableAt.toString(), proposedSlot: event.proposedSlot.toString() });
      } else if (event.kind === "ChangeProposed" || event.kind === "ChangeExecuted" || event.kind === "ChangeCanceled") {
        this.changes.delete(event.pocket); // A proposal without its id is one the pocket no longer holds.
      }
    }
  }

  /** The changes that have sat out both waits at `clock`. */
  due(clock: ClusterClock): PendingChange[] {
    return [...this.changes.values()].filter(change => timelockPassed({ executableAt: BigInt(change.executableAt), proposedSlot: BigInt(change.proposedSlot) }, clock));
  }

  forget(pocket: string): void {
    this.changes.delete(pocket);
  }

  get size(): number {
    return this.changes.size;
  }

  snapshot(): PendingChange[] {
    return [...this.changes.values()];
  }

  restore(entries: PendingChange[]): void {
    const restored = new Map<string, PendingChange>(), number = (value: unknown) => typeof value === "string" && /^(0|[1-9][0-9]{0,19})$/.test(value) && BigInt(value) <= 0xffffffffffffffffn;
    for (const { pocket, changeId, executableAt, proposedSlot } of entries) {
      if (typeof pocket !== "string" || new PublicKey(pocket).toBase58() !== pocket || restored.has(pocket) ||
        ![changeId, executableAt, proposedSlot].every(number)) throw new Error("invalid pending change in watcher snapshot");
      restored.set(pocket, { pocket, changeId, executableAt, proposedSlot });
    }
    this.changes.clear();
    for (const [pocket, change] of restored) this.changes.set(pocket, change);
  }
}

interface WatcherLimits {
  maximumPages?: number; maximumTransactions?: number; maximumDeliveries?: number; maximumTickMs?: number; pageSize?: number;
  /** Transactions read from the RPC at the same time. */
  fetchConcurrency?: number;
}
export interface WatcherOptions extends WatcherLimits {
  /** Least time between two reads from the provider (none if left out; the service sets one). */
  paceMs?: number;
  /** The same while a scan has more to read than one tick can finish. Left out, it is `paceMs`. */
  catchUpPaceMs?: number;
  /** Operator-supplied events for transactions no provider returns whole (`parseLogOverrides`). */
  logOverrides?: ReadonlyMap<string, GhostLinkEvent[]>;
}
/** Whether an event sets or clears a pocket's pending change. */
const changesPending = (event: PocketObservation): event is PocketObservation & { kind: "ChangeProposed" | "ChangeExecuted" | "ChangeCanceled"; pocket: string } =>
  event.kind === "ChangeProposed" || event.kind === "ChangeExecuted" || event.kind === "ChangeCanceled";
/** Pockets whose alerts are sent at the same time. */
const DELIVERY_WORKERS = 8;
/** An alert waits 5 s after its first failure, then twice as long each time, up to 5 minutes. */
const retryDelay = (failures: number) => Math.min(5000 * 2 ** (failures - 1), 300_000);
/** An alert older than this makes the service unready, so its operator learns that an owner was not told. */
const OVERDUE_MS = 300_000;
export class UndeliveredAlertsError extends Error {
  constructor(readonly count: number) { super(`notification delivery failed for ${count} alert${count === 1 ? "" : "s"}; saved for retry`); this.name = "UndeliveredAlertsError"; }
}

export class Watcher {
  private busy = false;
  private stopping = false;
  private head = -1;
  private readonly durableCranker?: DurableCranker;
  readonly pending = new PendingChanges();
  readonly state: WatcherState;
  readonly status = { lastSuccessAt: null as string | null, lastHeadAdvancedAt: null as string | null,
    lastError: null as string | null, catchingUp: true, pendingTransactions: 0, appliedThroughSlot: 0,
    undeliveredAlerts: 0, oldestUndeliveredAt: null as string | null, alertsGivenUp: 0 };
  /** Failed attempts per alert, by sequence. Kept in memory only, so a restart tries every saved alert again soon. */
  private readonly retries = new Map<number, { failures: number; at: number; refusedFor: number }>();
  /** Pockets in the order the crank last tried them, so that the one that has waited longest comes first. */
  private readonly cranked = new Set<string>();
  /** Proposals already reported as given up, so that each is logged once per start. */
  private readonly abandoned = new Set<string>();
  private readonly pace: RequestPace;
  private readonly pageSize: PageSize;
  private readonly failedReads: FailedReads;
  private readonly reader: TransactionReader;
  private readonly limits: Required<WatcherLimits>;
  private readonly logOverrides: ReadonlyMap<string, GhostLinkEvent[]>;
  constructor(private readonly connection: Connection, private readonly notifier: Notifier, private readonly largeFillUsdE6: bigint,
    cranker?: Keypair, state?: WatcherState, private readonly journal?: CrankJournal, { logOverrides, paceMs, catchUpPaceMs, ...options }: WatcherOptions = {}) {
    this.logOverrides = logOverrides ?? new Map();
    this.pace = new RequestPace(paceMs ?? 0, catchUpPaceMs); this.reader = this.pace.reader(connection, () => this.stopping);
    if (largeFillUsdE6 < 0n || largeFillUsdE6 > 0xffffffffffffffffn) throw new Error("invalid watcher alert threshold");
    this.limits = { maximumPages: 16, maximumTransactions: 1000, maximumDeliveries: 256, maximumTickMs: 10_000, pageSize: DEFAULT_PAGE_SIZE, fetchConcurrency: 16, ...options };
    for (const [name, maximum] of Object.entries({ maximumPages: 100, maximumTransactions: 10_000, maximumDeliveries: 1000, maximumTickMs: 30_000, pageSize: 1000, fetchConcurrency: 32 })) {
      const value = this.limits[name as keyof WatcherLimits];
      if (!Number.isSafeInteger(value) || value < 1 || value > maximum) throw new Error("invalid watcher work limits");
    }
    this.pageSize = new PageSize(this.limits.pageSize); this.failedReads = new FailedReads(connection, "confirmed");
    if (cranker && (!state || !journal || state.scope.genesisHash !== journal.scope.genesisHash || state.scope.payer !== cranker.publicKey.toBase58())) throw new Error("funded watcher requires scoped durable state and crank journal");
    if (journal && !cranker) throw new Error("crank journal requires its payer");
    // Only in-process observer fixtures may omit storage. Hosted startup always supplies a durable scoped database.
    this.state = state ?? new WatcherState(":memory:", randomBytes(32), { genesisHash: "11111111111111111111111111111111",
      pocketProgram: POCKET.toBase58(), payer: null, receiver: "fixture", threshold: largeFillUsdE6.toString() });
    if (this.state.scope.pocketProgram !== POCKET.toBase58() || this.state.scope.payer !== (cranker?.publicKey.toBase58() ?? null) ||
      this.state.scope.threshold !== largeFillUsdE6.toString()) throw new Error("watcher state configuration mismatch");
    this.pending.restore(this.state.snapshot().pending); this.reportOutbox(); this.status.appliedThroughSlot = this.state.through();
    if (cranker) this.durableCranker = new DurableCranker(connection, cranker, journal!);
  }
  get idle(): boolean { return !this.busy; }
  drain(): void { this.stopping = true; }
  close(): void { if (this.busy) throw new Error("watcher must drain before close"); this.stopping = true; this.state.close(); }
  ready(): boolean {
    try { this.state.assertOwned(); } catch { return false; }
    const fresh = (time: string | null) => time !== null && Date.now() - Date.parse(time) >= 0 && Date.now() - Date.parse(time) < 30_000;
    const oldest = this.status.oldestUndeliveredAt;
    if (oldest !== null && Date.now() - Date.parse(oldest) >= OVERDUE_MS) return false;
    return !this.stopping && !this.status.catchingUp && this.status.lastError === null && fresh(this.status.lastSuccessAt) && fresh(this.status.lastHeadAdvancedAt);
  }
  /** What `/health` and `/ready` show. `lastError` is one of this service's own messages, never provider or receiver text. */
  health() {
    const { lastError, catchingUp, pendingTransactions, appliedThroughSlot, undeliveredAlerts, oldestUndeliveredAt, alertsGivenUp } = this.status;
    return { ready: this.ready(), lastError, catchingUp, pendingTransactions, appliedThroughSlot, undeliveredAlerts, oldestUndeliveredAt, alertsGivenUp };
  }
  async tick(): Promise<void> {
    if (this.busy || this.stopping) return;
    this.busy = true;
    // Reading, sending and cranking each get their own time, so a long history cannot hold back saved alerts.
    const budget = () => { const deadline = Date.now() + this.limits.maximumTickMs; return () => !this.stopping && Date.now() < deadline; };
    let complete = false, undelivered = 0;
    try {
      try { complete = await this.ingest(budget()); }
      finally { undelivered = await this.deliver(budget()); } // Saved alerts go out even while the chain cannot be read.
      if (complete && this.durableCranker && !this.stopping) await this.crank(budget());
    } finally { this.busy = false; }
    if (undelivered) throw new UndeliveredAlertsError(undelivered);
  }
  /** Reads the chain and saves progress together with the alerts it raises. True once the scan is finished. */
  private async ingest(available: () => boolean): Promise<boolean> {
    try {
      this.state.renew();
      if (!this.state.scan()) {
        const head = await this.ask(() => this.connection.getSlot("confirmed"));
        if (!available()) return false;
        if (head > this.head) { this.head = head; this.status.lastHeadAdvancedAt = new Date().toISOString(); }
        this.state.begin(head);
      }
      for (let n = 0; n < this.limits.maximumPages && available(); n++) {
        const scan = this.state.scan()!; if (scan.done) break;
        if (!await this.pace.turn(available)) break;
        const { limit } = this.pageSize;
        let page: ConfirmedSignatureInfo[];
        try { page = await this.connection.getSignaturesForAddress(POCKET, { limit, before: scan.before, minContextSlot: scan.upperSlot }, "confirmed"); }
        catch (error) {
          if (isOversized(error) && this.pageSize.shrink()) continue; // The same place again, with a smaller page.
          throw error;
        }
        this.state.page(scan.before, page, limit); this.pageSize.answered(); this.pace.answered();
      }
      let full = false;
      for (let processed = 0; processed < this.limits.maximumTransactions && available();) {
        if (!(this.status.pendingTransactions = this.state.count())) break;
        if ((full = !this.makeRoom())) break;
        const count = await this.process(Math.min(this.limits.fetchConcurrency, this.limits.maximumTransactions - processed), available); if (!count) break;
        processed += count;
      }
      const complete = this.state.finish(); this.pace.catchUp(!complete && !full);
      this.status.catchingUp = !complete; this.status.pendingTransactions = this.state.count(); this.status.appliedThroughSlot = this.state.through();
      if (complete) this.status.lastSuccessAt = new Date().toISOString();
      this.status.lastError = full ? "undelivered alerts reached capacity; reading continues once the receiver accepts one or has refused one for 24 hours" : null;
      return complete;
    } catch (error) {
      this.status.catchingUp = true; this.pace.catchUp(false);
      if (!(error instanceof UnreadableTransactionError)) this.pace.refused(); // A rate limit looks like any other failure from here.
      this.status.lastError = error instanceof UnreadableTransactionError ? error.message : "watcher progress failed; preserving durable work";
      throw error;
    }
  }
  /** Reads the next transactions in parallel and saves, in order, those before the first one that failed or was not read. */
  private async process(limit: number, available: () => boolean): Promise<number> {
    let room = OUTBOX_CAPACITY - this.state.undelivered(); // One read for each free place: most raise one alert or none.
    const observations = this.state.next(Math.min(limit, room)); if (!observations.length) return 0;
    if (this.failedReads.suspects(observations[0]!.signature)) {
      const { cursor } = this.state.snapshot();
      await this.ask(() => this.failedReads.test(cursor !== undefined && !this.logOverrides.has(cursor) ? cursor : undefined));
    }
    const reads = await Promise.allSettled(observations.map(async observation =>
      observation.failed || observation.known ? [] : await this.pace.turn(available) ? this.read(observation) : undefined));
    for (const [n, { failed, known, signature }] of observations.entries()) {
      const read = reads[n]!; if (!failed && !known && read.status === "fulfilled" && read.value && !this.logOverrides.has(signature)) this.failedReads.loaded(signature);
    }
    const steps: (Step & { changed?: string[] })[] = [], candidate = new PendingChanges(); candidate.restore(this.state.snapshot().pending);
    let failure: { error: unknown } | undefined;
    for (const [n, read] of reads.entries()) {
      if (read.status === "rejected") { failure = { error: this.failedReads.failed(observations[n]!.signature, read.reason) }; break; }
      if (!read.value || room <= 0) break; // Its turn never came, or the alerts before it filled the outbox: read it later.
      const observation = observations[n]!, events: PocketObservation[] = read.value, changed = [...new Set(events.filter(changesPending).map(event => event.pocket))];
      // A late transaction does not undo what newer ones did to the same pocket. Its alerts are sent all the same.
      const settled = observation.late && this.state.changedAfter(observation); candidate.observe(settled ? events.filter(event => !changesPending(event) || !settled.has(event.pocket)) : events);
      const alerts = eventsToNotifications(events, this.largeFillUsdE6); room -= alerts.length;
      steps.push({ observation, pending: candidate.snapshot(), alerts, changed });
    }
    this.state.renew(); this.state.record(steps); this.pending.restore(this.state.snapshot().pending);
    if (failure) throw failure.error;
    return steps.length;
  }
  /**
   * True if the outbox has room. A full one gets it by abandoning the oldest alerts the receiver has refused
   * for a day, after writing each to the log in full. False if that is not enough: a younger one is never given up.
   */
  private makeRoom(): boolean {
    while (this.state.undelivered() >= OUTBOX_CAPACITY) { // One transaction with several alerts can overfill it.
      const hopeless = [...this.retries].filter(([, retry]) => retry.refusedFor >= GIVE_UP_AFTER_MS).map(([sequence]) => sequence);
      if (!hopeless.length) return false;
      const oldest = Math.min(...hopeless);
      this.state.giveUp(oldest, ({ subject, body, queuedAt, refusedSince }) => console.error(JSON.stringify({ event: "watcher_alert_given_up", subject, body,
        queuedAt: new Date(queuedAt).toISOString(), refusedSince: new Date(refusedSince!).toISOString() })));
      this.retries.delete(oldest);
    }
    return true;
  }
  /**
   * One pass over the saved alerts that are due. Alerts of one pocket go out one after the other, in order;
   * pockets take turns. Every attempt repeats the exact saved body and `eventId`. Returns the failed attempts.
   */
  private async deliver(available: () => boolean): Promise<number> {
    const queues = new Map<string, QueuedAlert[]>(), now = Date.now(), alerts = this.state.outbox(), waiting = new Set(alerts.map(alert => alert.sequence));
    for (const sequence of this.retries.keys()) if (!waiting.has(sequence)) this.retries.delete(sequence);
    // In a full outbox, alerts refused for a day get their last attempt first: it decides whether they are given up.
    const last = new Set((alerts.length < OUTBOX_CAPACITY ? [] : alerts).filter(alert => alert.refusedSince !== undefined && now - alert.refusedSince >= GIVE_UP_AFTER_MS &&
      (this.retries.get(alert.sequence)?.refusedFor ?? 0) < GIVE_UP_AFTER_MS).slice(0, Math.ceil(this.limits.maximumDeliveries / 2)).map(alert => alert.sequence));
    // Then come first attempts, so that refused alerts never crowd out a new one, and then retries.
    const rank = (alert: QueuedAlert) => last.has(alert.sequence) ? -1 : this.retries.get(alert.sequence)?.at ?? 0;
    for (const alert of alerts.filter(alert => rank(alert) <= now).sort((a, b) => rank(a) - rank(b) || a.sequence - b.sequence)) {
      const pocket = String(alert.body.pocket), queue = queues.get(pocket); if (queue) queue.push(alert); else queues.set(pocket, [alert]);
    }
    const due = [...queues.values()]; let attempts = 0, failed = 0;
    const worker = async () => {
      for (let queue = due.shift(); queue; queue = due.shift()) {
        if (attempts >= this.limits.maximumDeliveries || !available()) return;
        const alert = queue.shift()!; attempts++; this.state.renew();
        let accepted = true; try { await this.notifier.notify(alert.subject, structuredClone(alert.body)); } catch { accepted = false; }
        if (accepted) { this.state.acknowledge(alert); this.retries.delete(alert.sequence); }
        else {
          const failures = (this.retries.get(alert.sequence)?.failures ?? 0) + 1;
          this.retries.set(alert.sequence, { failures, at: Date.now() + retryDelay(failures), refusedFor: this.state.refuse(alert) }); failed++;
        }
        if (queue.length) due.push(queue);
      }
    };
    const results = await Promise.allSettled(Array.from({ length: DELIVERY_WORKERS }, worker));
    this.reportOutbox();
    for (const result of results) if (result.status === "rejected") throw result.reason;
    return failed;
  }
  private reportOutbox(): void {
    const alerts = this.state.outbox(); this.status.undeliveredAlerts = alerts.length; this.status.alertsGivenUp = this.state.givenUp();
    this.status.oldestUndeliveredAt = alerts.length ? new Date(Math.min(...alerts.map(alert => alert.queuedAt))).toISOString() : null;
  }
  private async read(listed: { signature: string; slot: number }): Promise<PocketObservation[]> {
    const supplied = this.logOverrides.get(listed.signature);
    if (!supplied) { const observed = await observeTransaction(this.reader, listed); this.pace.answered(); return observed; }
    console.warn(`watcher used the operator-supplied log for transaction ${listed.signature}`);
    return placed(supplied, listed.slot);
  }
  /** A read the tick cannot do without. While draining it does not wait for its turn. */
  private ask<T>(read: () => Promise<T>): Promise<T> { return this.pace.ask(read, () => this.stopping); }
  private async crank(available: () => boolean): Promise<void> {
    this.state.renew(); this.pending.restore(this.state.snapshot().pending);
    const clock = await this.ask(() => readClusterClock(this.connection, "confirmed"));
    const due = this.pending.due(clock).filter(change => !this.givenUp(change)).map(change => change.pocket);
    const pockets = new Set([...this.journal!.outstanding(), ...due]);
    // Never help execute a change whose alert still waits for the receiver.
    for (const alert of this.state.outbox()) pockets.delete(String(alert.body.pocket));
    // Pockets take turns: a change that keeps failing, or keeps waiting, must not use up every tick before another owner's.
    for (const pocket of this.cranked) if (!pockets.has(pocket)) this.cranked.delete(pocket);
    const waiting = [...[...pockets].filter(pocket => !this.cranked.has(pocket)), ...this.cranked];
    let admitted = 0;
    for (const pocket of waiting) {
      if (!available() || admitted++ >= this.limits.maximumTransactions) break;
      this.cranked.delete(pocket); this.cranked.add(pocket);
      this.state.renew();
      try { await this.durableCranker!.execute(pocket); }
      catch { console.error("watcher crank not confirmed; retaining pending change"); }
    }
  }
  /** Whether the crank is finished with a change. If the chain still holds it, that is reported once: nobody executes it unless somebody else does. */
  private givenUp(change: PendingChange): boolean {
    const proposal = proposalId(change), key = `${change.pocket}:${proposal}`;
    if (!this.journal!.settled(change.pocket, proposal)) return false;
    if (this.journal!.get(change.pocket)!.state !== "finalized" && !this.abandoned.has(key)) {
      this.abandoned.add(key); console.error(JSON.stringify({ event: "watcher_crank_given_up", pocket: change.pocket, changeId: change.changeId }));
    }
    return true;
  }
  /** Ticks at once and then every `intervalMs`; while history remains to be read, the next tick follows directly. */
  start(intervalMs = 5000): { stop(): void } {
    if (!Number.isSafeInteger(intervalMs) || intervalMs < 100 || intervalMs > 30_000) throw new Error("invalid watcher polling interval");
    let timer: NodeJS.Timeout | undefined, stopped = false;
    const run = async () => {
      const started = Date.now(); let backlog = false;
      try { await this.tick(); backlog = this.status.catchingUp && this.status.lastError === null; } catch (error) { reportPollFailure(error); }
      if (!stopped) timer = setTimeout(run, backlog ? 0 : Math.max(0, intervalMs - (Date.now() - started)));
    };
    timer = setTimeout(run, 0);
    return { stop: () => { stopped = true; clearTimeout(timer); } };
  }
}

/** Provider and receiver errors can carry credentials; only our own diagnosis of a transaction is printed. */
function reportPollFailure(error: unknown): void {
  console.error(error instanceof UnreadableTransactionError ? `watcher stopped at an unreadable transaction: ${error.message}; see "Unreadable transactions" in docs/WATCHER-OPERATIONS.md` :
    error instanceof UndeliveredAlertsError ? `watcher ${error.message}` : "watcher poll failed; preserving saved progress");
}

function readLogOverrides(path: string | undefined): Map<string, GhostLinkEvent[]> {
  if (!path) return new Map();
  let text: string;
  try { text = readFileSync(path, "utf8"); } catch { throw new StartupError(`WATCHER_LOG_OVERRIDES_PATH: cannot read ${path}`); }
  try { return parseLogOverrides(text); } catch (error) { throw new StartupError(`WATCHER_LOG_OVERRIDES_PATH: ${(error as Error).message}`); }
}

// Entry point when run directly.
const isMain = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
async function main() {
  const env = process.env;
  const genesisHash = requireGenesis(env, "WATCHER_GENESIS_HASH");
  const statePath = requireVariable(env, "WATCHER_STATE_PATH", "the state.sqlite created by dist/initialize.js");
  const keyPath = requireVariable(env, "WATCHER_STATE_KEY_PATH", "the state-key created by dist/initialize.js");
  const stateId = requirePin(env, "WATCHER_STATE_ID", "stateId");
  checkDeploymentGenesis("WATCHER_GENESIS_HASH", DEPLOYMENT, genesisHash);
  const portName = env.WATCHER_PORT !== undefined ? "WATCHER_PORT" : "PORT";
  const port = portVariable(env, portName, 8791), interval = integerVariable(env, "WATCHER_POLL_MS", 5000, 100, 30_000);
  const rpc = openRpc(env, genesisHash, HISTORY_READER);
  let journal: CrankJournal | undefined, state: WatcherState | undefined;
  const server = createServer();
  try {
    await probeRpc(rpc, "WATCHER_GENESIS_HASH");
    const webhookSecret = env.NOTIFY_WEBHOOK_SECRET || undefined;
    if (webhookSecret !== undefined && Buffer.byteLength(webhookSecret, "utf8") < MIN_WEBHOOK_SECRET_BYTES) {
      // Never echo the configured secret in startup diagnostics.
      throw new StartupError(`NOTIFY_WEBHOOK_SECRET: must be at least ${MIN_WEBHOOK_SECRET_BYTES} bytes`);
    }
    let notifier: Notifier = new ConsoleNotifier();
    if (env.NOTIFY_WEBHOOK) {
      // The endpoint can carry a credential in its path or query: the reason is shown, never the URL.
      try { notifier = new WebhookNotifier(env.NOTIFY_WEBHOOK, fetch, webhookSecret ? { secret: webhookSecret } : {}); }
      catch (error) { throw new StartupError(`NOTIFY_WEBHOOK: ${(error as Error).message}`); }
    }
    const thresholdText = env.LARGE_FILL_USD_E6 ?? "100000000";
    if (!/^(0|[1-9][0-9]{0,19})$/.test(thresholdText) || BigInt(thresholdText) > 0xffffffffffffffffn) throw new StartupError("LARGE_FILL_USD_E6 must be a whole number of micro-dollars");
    const threshold = BigInt(thresholdText);
    const cranker = env.GHOSTLINK_WATCHER_KEYPAIR ? readKeypair("GHOSTLINK_WATCHER_KEYPAIR", env.GHOSTLINK_WATCHER_KEYPAIR) : undefined;
    if (cranker) {
      const funded = "a funded watcher (GHOSTLINK_WATCHER_KEYPAIR is set) needs the crank journal from dist/initialize.js funded";
      const journalPath = requireVariable(env, "WATCHER_JOURNAL_PATH", funded), journalKeyPath = requireVariable(env, "WATCHER_JOURNAL_KEY_PATH", funded);
      const journalId = requirePin(env, "WATCHER_JOURNAL_ID", "journalId");
      requireVariable(env, "WATCHER_TOTAL_BUDGET_LAMPORTS", "the cumulative crank fee budget recorded in deployment.json limits");
      const journalKey = readStorageKey("WATCHER_JOURNAL_KEY_PATH", journalKeyPath);
      try {
        journal = openState("WATCHER_JOURNAL_PATH", journalPath,
          "check WATCHER_JOURNAL_KEY_PATH, WATCHER_JOURNAL_ID, the budget variables and GHOSTLINK_WATCHER_KEYPAIR against its deployment.json",
          () => CrankJournal.openExisting(journalPath, journalKey, { genesisHash, pocketProgram: POCKET.toBase58(), payer: cranker.publicKey.toBase58() }, {
            maximumFeeLamports: Number(env.WATCHER_MAX_FEE_LAMPORTS ?? 20_000), totalBudgetLamports: Number(env.WATCHER_TOTAL_BUDGET_LAMPORTS),
          }, journalId));
      } finally { journalKey.fill(0); }
    }
    const key = readStorageKey("WATCHER_STATE_KEY_PATH", keyPath);
    try {
      state = openState("WATCHER_STATE_PATH", statePath,
        "check WATCHER_STATE_KEY_PATH, WATCHER_STATE_ID, NOTIFY_WEBHOOK, LARGE_FILL_USD_E6, WATCHER_GENESIS_HASH and GHOSTLINK_DEPLOYMENT against its deployment.json",
        () => WatcherState.openExisting(statePath, key, { genesisHash, pocketProgram: POCKET.toBase58(), payer: cranker?.publicKey.toBase58() ?? null,
          receiver: createHash("sha256").update(env.NOTIFY_WEBHOOK ?? "console").digest("hex"), threshold: threshold.toString() }, stateId));
    } finally { key.fill(0); }
    const watcher = new Watcher(rpc.connection, notifier, threshold, cranker, state, journal, {
      logOverrides: readLogOverrides(env.WATCHER_LOG_OVERRIDES_PATH),
      maximumPages: Number(env.WATCHER_PAGES_PER_TICK ?? 16), maximumTransactions: Number(env.WATCHER_TRANSACTIONS_PER_TICK ?? 1000),
      fetchConcurrency: Number(env.WATCHER_FETCH_CONCURRENCY ?? 16), ...paceVariable(env, "WATCHER_PACE_MS"),
      maximumDeliveries: Number(env.WATCHER_DELIVERIES_PER_TICK ?? 256), maximumTickMs: Number(env.WATCHER_TICK_BUDGET_MS ?? 10_000),
    });
    server.requestTimeout = 5000; server.headersTimeout = 5000; server.keepAliveTimeout = 1000; server.maxConnections = 64;
    server.on("request", (req, res) => {
      const route = req.method === "GET" && (req.url === "/ready" || req.url === "/health");
      const health = watcher.health(); res.writeHead(route ? (req.url === "/ready" && !health.ready ? 503 : 200) : 404, { "content-type": "application/json" });
      res.end(JSON.stringify(route ? health : { error: "not found" }));
    });
    await listen(server, port, portName);
    const polling = watcher.start(interval);
    let stopping = false;
    const shutdown = (failed = false) => {
      if (stopping) return;
      stopping = true; polling.stop(); clearInterval(lease); watcher.drain(); server.close();
      const deadline = setTimeout(() => { server.closeAllConnections(); rpc.close(); state?.close(); journal?.close(); process.exit(1); }, 30_000); deadline.unref();
      const drain = setInterval(() => {
        if (!watcher.idle) return;
        clearInterval(drain); clearTimeout(deadline); server.closeAllConnections(); rpc.close(); watcher.close(); journal?.close();
        if (failed) process.exitCode = 1;
      }, 50);
    };
    const lease = setInterval(() => { try { state!.renew(); } catch { shutdown(true); } }, 15_000);
    process.once("SIGTERM", () => shutdown()); process.once("SIGINT", () => shutdown());
    console.log(`ghostlink watcher running on :${port}`);
  } catch (error) { server.close(); rpc.close(); state?.close(); journal?.close(); throw error; }
}
if (isMain) void main().catch(error => {
  console.error(describeStartupFailure("watcher startup failed", error, "watcher startup failed; check approved configuration and dependencies"));
  process.exitCode = 1;
});
