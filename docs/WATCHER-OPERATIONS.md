# Watcher delivery and timelock execution

The watcher reads confirmed Pocket events, forwards notifications about opened sessions, proposed and executed changes and large fills to an operator-configured receiver, and optionally pays for permissionless execution of a due change. Owner authorization and the timelock are enforced by the program. Revoking a session and cancelling a proposed change are separate owner actions. A notification is information to review, not permission to trade or change a pocket.

## Configuration

- `WATCHER_GENESIS_HASH`: independently approved chain identity; required.
- `GHOSTLINK_DEPLOYMENT`: path to the [deployment manifest](DEPLOYMENTS.md) naming the cluster, genesis and program IDs. Unset means the built-in localnet deployment, which refuses public genesis hashes. Use the same value for `initialize.js` and the service: the saved scope pins the programs, so state from one deployment never starts under another.
- `WATCHER_STATE_PATH` and `WATCHER_STATE_KEY_PATH`: required durable SQLite queue/checkpoint path and a private file of exactly 32 raw encryption-key bytes. Legacy JSON is refused; preserve it for an independently checked migration.
- `WATCHER_STATE_ID`: required independently retained 64-character lowercase hex observation-state instance ID. Startup must match it before acquiring the worker lease.
- `RPC_ENDPOINTS_PATH` or `RPC_URL`: approved providers, as described in [RPC operations](RPC-OPERATIONS.md).
- `NOTIFY_WEBHOOK`: optional HTTPS receiver. Only local fixtures may use loopback HTTP. Without it, events are printed to the process console; that does not deliver them to an owner.
- `NOTIFY_WEBHOOK_SECRET`: optional shared HMAC-SHA256 signing secret for `NOTIFY_WEBHOOK` (at least 32 bytes; shorter values are refused at startup and never logged). When set, each POST includes `X-GhostLink-Timestamp` and `X-GhostLink-Signature: v1=<hex>`.
- `GHOSTLINK_WATCHER_KEYPAIR`: optional fee-payer file outside the repository. Omitting it disables execution of pending changes.
- `WATCHER_JOURNAL_PATH` and `WATCHER_JOURNAL_KEY_PATH`: required when a payer is configured. The first is a persistent SQLite path, the second a private file of 32 raw random encryption-key bytes. Keep both outside the repository, preserve the database and its WAL, and use the same database for every funded worker with this payer.
- `WATCHER_JOURNAL_ID`: independently retained crank-journal instance ID, required in funded mode. It is separate from the observation-state ID and both encryption keys.
- `WATCHER_TOTAL_BUDGET_LAMPORTS`: explicit positive cumulative fee cap required for funded execution. This cap does **not** renew daily or reset on restart. Raising it requires an operator configuration change after reviewing prior spending. `WATCHER_MAX_FEE_LAMPORTS` defaults to 20000 and cannot exceed the total cap.
- `WATCHER_POLL_MS`: 100–30000 milliseconds, default 5000. `LARGE_FILL_USD_E6` defaults to 100000000 ($100).
- `WATCHER_PORT`: readiness/liveness HTTP port, falling back to `PORT` or 8791. Keep it behind operator network controls.
- `WATCHER_PAGES_PER_TICK`, `WATCHER_TRANSACTIONS_PER_TICK`, `WATCHER_DELIVERIES_PER_TICK`: defaults 16/1000/256, maxima 100/10000/1000. A page holds at most 250 signatures. When the provider's answer is larger than the RPC pool accepts, the watcher asks for half as many at the same place, down to one, and for more again once pages arrive.
- `WATCHER_FETCH_CONCURRENCY`: transactions read from the provider at once, default 16, maximum 32.
- `WATCHER_PACE_MS`: least time between two reads, however many run at once. Maximum 1000. Unset, it is 120, and down to 40 while the watcher is behind and the provider refuses nothing. 120 allows about 8 reads a second, which is about 17 requests a second because the RPC pool checks the chain before each read; 40 allows about 25 reads and 50 requests. A value you set is never undercut, also when it is 120. On a paid provider lower it: 20 allows about 50 reads a second, and 0 sets no limit. Raise it for a provider that allows less. Solana's [public endpoints](https://solana.com/docs/references/clusters) allow less than the default: when this was written, 40 requests of one kind in 10 seconds for everything you run on one address. Set this and `INDEXER_PACE_MS` to 600 or more there. When the provider refuses or fails a read, for example with HTTP 429, the time between reads doubles, up to one second, and shrinks slowly back to your setting as reads succeed. After a refusal the watcher also keeps to 120 ms for five minutes, even if it is behind. The crank's own transactions do not wait for it.
- `WATCHER_LOG_OVERRIDES_PATH`: optional JSON file with complete logs for [unreadable transactions](#unreadable-transactions).
- `WATCHER_TICK_BUDGET_MS`: default 10000, maximum 30000. This limits admission; an already admitted RPC, crank or receiver call finishes under its own transport deadline.

The entry point verifies the approved chain before starting. The same bounded HTTP pool performs polling, submission and confirmation; it never switches to an unapproved WebSocket provider. Startup and polling diagnostics omit raw provider/receiver exceptions and credentials. Importing the watcher class does not start a process or deliver notifications.

## Explicit initialization

After building the watcher, initialize a new disposable development observer from the repository root:

```sh
WATCHER_GENESIS_HASH='<independently-approved-local-genesis>' \
  node services/watcher/dist/initialize.js observer /private/new-watcher
```

Use `funded` instead of `observer` and provide `WATCHER_TOTAL_BUDGET_LAMPORTS` for a new fee-paying watcher. The initializer uses the same receiver and alert-threshold environment as the service. It validates a configured receiver URL without contacting it. It never funds an account, starts a service or adopts `GHOSTLINK_WATCHER_KEYPAIR` from the environment. Funded mode generates a fresh payer and independent state/journal encryption keys; observer mode generates no payer or crank journal.

The output directory must not exist. `deployment.json` is written last and records the state ID, optional journal ID, scope, fee limits and relative filenames. Preserve partial output for inspection if initialization fails; an existing directory is never overwritten. Retain the manifest separately in protected operator configuration. Map its files to the path/key variables above and pin its IDs explicitly. Keep the same receiver, threshold, mode, genesis and fee-limit configuration. Verify the new payer before funding it. Generated keys, state, manifests and WAL files belong outside source control, with service-account-only permissions; use explicit ACLs on Windows.

Hosted startup opens authenticated existing storage only. Missing/empty files, absent instance IDs, wrong instances, missing required tables, missing snapshot/progress records or a missing cumulative-spending record are refused. A different valid database with the same encryption key/scope cannot satisfy the original pin. Startup never discovers a replacement ID from the configured file, recreates history or assigns zero to an absent spending record. Observation-state identity is checked before taking its lease; a wrong pin cannot take ownership from another worker.

The low-level constructors remain for explicit provisioning and disposable fixtures. Use `WatcherState.openExisting` and `CrankJournal.openExisting` for restart. Legacy state without pins needs independent history review and a controlled migration; do not use the initializer to reset an existing funded payer or notification queue. Both stores continue to refuse authenticated restore epochs. A pin detects substitution, not an authentic manual rollback of the same database. Coordinated backup reconciliation, key/payer migration and recovery tooling remain release gates.

## State, delivery and retries

The encrypted checkpoint, in-progress scan and delivery records bind the genesis, Pocket program, payer/observer mode, alert threshold and receiver identity. The hosted receiver identity is a SHA-256 digest of its complete configured URL (or console mode); no receiver credentials are stored in queue metadata. Changing these settings, including URL credentials, requires a coordinated reviewed migration. Wrong keys/scopes and marked backup restore epochs are refused. Do not import a JSON cursor, reset state, change paths or restore an old copy to bypass missing history or replay warnings. Automatic migration, backup reconciliation and state-key/receiver rotation remain release work.

A fenced 90-second lease permits one state owner; hosted workers renew every 15 seconds and release it after draining. After a crash, wait for lease expiry. Stale owners cannot checkpoint or acknowledge after takeover. An external request already in flight can still reach its receiver after takeover, so the receiver must deduplicate; leases do not make HTTP side effects exactly-once. Separate database copies do not coordinate ownership. Host clock correctness and local durable storage are prerequisites.

Each scan captures one confirmed head slot and persists newest-first pagination. Newer signatures wait for the next scan. A saved cursor must appear in provider history; repeated pages, missing cursors, slot regressions, identity/status conflicts and inconsistent logs stop advancement. All pages are staged before chronological processing, preserving same-slot order. Providers sometimes list a transaction late, after newer ones. So each scan reads the list on past its cursor, down to 300 slots (about two minutes) before the end of the previous scan, and processes what it does not know. The signatures it processed in that range are saved with its progress, so no alert is sent twice. A late alert can arrive after newer ones: `observedSlot` gives the order. A late transaction does not bring back a proposed change that a newer one executed or cancelled. 300 slots is more than twice the 128 at which a node calls itself behind by default. A transaction listed later than that is not found, and nothing reports it. Bounded ticks resume their saved page position rather than gathering the entire backlog in a JavaScript array, and while history remains to be read the next tick follows at once. Failed transactions and transactions with no top-level instruction to the Pocket program are skipped, whatever their log says. Public signatures, slots and queue ordering are plaintext SQLite metadata; restrict the whole directory, database and WAL. Checkpoint/scan/lease/alert records and queued observations use authenticated encryption scoped to the deployment and record identity. The protected remaining-count/ordinal detects deleted or reordered queued observations; changed public metadata is checked against its authenticated record. This does not authenticate the original RPC provider history.

Anyone can name a GhostLink program in a transaction that does nothing to it. Such a transaction changes no tree and raises no alert, but it is listed with the others and has to be read. Many of them put the watcher behind; it reads all of them and loses nothing, and alerts arrive later until it has caught up. What helps is a provider of your own or a paid plan, with a lower `WATCHER_PACE_MS`.

Reading the chain and delivering alerts are separate. One FULL SQLite transaction saves the exact notification bodies in an outbox, each with a stable `eventId`, together with the cursor and pending changes, and dequeues the observations. A failed commit saves none of it, and the observations are read again. Only then is a receiver contacted. Each successful response is acknowledged durably on its own.

An alert that fails is tried again after 5 seconds, then after twice as long each time, up to 5 minutes. Every alert has its own retries, so a refused one never holds back another. Alerts of one pocket are sent one after the other, in order, but a refused one can arrive after later ones: `observedSlot` gives their order. New alerts are sent before retries. Up to 8 deliveries run at once. A restart tries every saved alert again at once. A lost reply or a crash before acknowledgment can redeliver the same body and ID. The receiver should atomically deduplicate `eventId` with its own durable handoff; HTTP success means receiver acceptance, not proof that a person saw the warning. There is no exactly-once delivery claim.

The outbox holds 10,000 alerts. When it is full, reading waits until there is room. The watcher follows every pocket of the deployment, not only yours, so the receiver should answer with a success status for pockets it does not care about too.

So that alerts nobody will ever accept cannot stop the watcher for every pocket, a full outbox gives up the oldest alert that has been refused, or not answered, for at least 24 hours. It writes the alert in full to its error log as one JSON line, `{"event":"watcher_alert_given_up","subject":...,"body":...,"queuedAt":...,"refusedSince":...}`, and counts it in `alertsGivenUp` of `/health`, which survives a restart. The 24 hours run from the first refusal, and only an alert that was refused again after them qualifies. A younger alert is never given up: if none qualifies, reading waits. While there is room, nothing is given up, however old it is. Collect these lines and alert on the count: each is a warning an owner did not get.

Notifications are sent when:

- a session is opened on a pocket (`Session opened on your pocket`, with the pocket and the slot the session expires at), so an owner sees one they did not open;
- a change is proposed or executed;
- a fill is at or above the large-fill threshold.

An alert for a proposed change states both waits, because the change can be executed only once both are over:

- `changeId`: the change's number in this pocket. A pocket never uses one twice, so a change that is cancelled and proposed again raises a new alert with a new id and new waits.
- `executableAt`: unix seconds on the cluster's clock, 24 hours after the proposal.
- `executableFromSlot`: the slot at which the second wait ends, 216,000 slots after the proposal. After an outage the time can have passed while this slot is still far away.

They include `signature`, `observedSlot`, `observedCommitment: "confirmed"`, `genesisHash` and `pocketProgram`. Confirmed observations are provisional and may be orphaned; they are timely warnings, not finality certificates or authority to execute an action. If a saved cursor disappears on a fork or from pruned history, the worker stops and needs independent reconciliation. Finality reconciliation/retraction of earlier alerts remains a release gate. Bootstrap requires complete archival history; readiness is not proof that the provider returned every event. While an alert for a pocket is undelivered, no new packet is prepared for that pocket. Other pockets go on. An alert that was given up no longer counts.

Webhook delivery has a 15-second deadline, refuses redirects and cancels unused response bodies. Only connect a receiver approved to receive these events; test with synthetic/local receivers before contacting real users. When `NOTIFY_WEBHOOK_SECRET` is unset, requests are unsigned and the receiver must rely on TLS and a private URL, such as an unguessable path or query token.

When `NOTIFY_WEBHOOK_SECRET` is set (at least 32 random bytes), the watcher signs `${timestamp}.${rawBody}` with HMAC-SHA256 and sends:

- `X-GhostLink-Timestamp`: unix seconds when the request was signed.
- `X-GhostLink-Signature`: `v1=<hex>` lowercase hex digest.
- `X-GhostLink-Delivery`: the alert's stable `eventId` (matching `body.eventId` across retries, for deduplication).

Receivers should verify the signature over the raw request body using constant-time comparison and reject timestamps outside a short window (for example, 5 minutes) to prevent replay:

```js
import { createHmac, timingSafeEqual } from "node:crypto";

function verifyWatcherWebhook(rawBody, headers, secret, maxAgeSecs = 300) {
  const ts = headers["x-ghostlink-timestamp"];
  const sig = headers["x-ghostlink-signature"];
  if (typeof ts !== "string" || !/^\d+$/.test(ts) || typeof sig !== "string" || !sig.startsWith("v1=")) {
    return false;
  }
  const age = Math.abs(Math.floor(Date.now() / 1000) - Number(ts));
  if (age > maxAgeSecs) return false;
  const expected = Buffer.from(createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex"), "utf8");
  const received = Buffer.from(sig.slice(3), "utf8");
  return expected.length === received.length && timingSafeEqual(expected, received);
}
```

The watcher stages at most 1,000,000 transactions at a time. A scan with more is processed in parts, the oldest first. The list arrives newest first, so the watcher sets the newer part aside, goes on to the older ones, processes them, and then lists the newer part again. Until the last part is done, `catchingUp` stays true and `pendingTransactions` counts only the part being read. A derived pending snapshot holds at most 100,000 proposals and each encrypted state record is capped at 16 MiB. State saved by an earlier version is converted when it is opened. It has no record of what was processed, so the search for late transactions starts with those of the next scan. Transactions are limited to 2048 log lines, 64 KiB of logs and 256 decoded events/alerts. Capacity exhaustion refuses progress without discarding history. Pending snapshots are still materialized/serialized; crank-journal inventory, storage scaling, actual throughput and retention need pilot load/soak validation.

The shared event decoder follows the current PocketV4 `Filled` layout, including trade `mode` and `releasedCostUsdE6`. Truncated/legacy layouts and unsupported modes are refused. Indexed activity retains both fields. Large-fill alerts use the recorded input USD value; an unpriced speculative exit records zero input valuation, and its released historical cost must not be presented as current market value. This is not full strategy P&L monitoring.

Before funding a crank, the watcher requires that the pocket has no undelivered alert, renews state ownership and reads the current Pocket account through its approved provider. It checks program ownership, layout, PDA and the current proposal, and reads the cluster's clock account at a slot no older than the pocket it read. It signs, reserves and sends nothing until both waits are over, so no fee is spent on a transaction the program would refuse as too early. A new policy also waits until the pocket has no open speculative position, because the program refuses it before that. The encrypted journal is bound to genesis, program and payer. A SQLite FULL transaction saves the exact signed packet and reserves its quoted network fee atomically before broadcast. The cumulative record is explicitly initialized once, including its initial zero; deleting it is an error, never a fee reset. Identity/spending checks precede preparation and the final saved-row update before broadcast. Write failure or an excessive/unavailable fee refuses the send. Two workers sharing that journal resolve to one packet and one reservation. Separate databases do not share a budget or transaction identity.

Retries and restarts reconcile the saved signature and can rebroadcast only its original bytes. The sender checks the packet's signature, payer and complete expected instruction message, compares the RPC acknowledgment and confirms only that locally known ID. A packet that was dropped is sent again on the next tick for as long as its blockhash can still be valid. A confirmed observation stops rebroadcast until finalized resolution or proven expiry; only actual successful `ChangeExecuted`/`ChangeCanceled` events clear pending notifications. A lost response does not authorize a fresh packet or refund the reserved fee.

A replacement for the same proposal requires absent signature history, finalized height beyond the saved expiry, read no earlier than the newest finalized slot seen, a finalized invalid blockhash and the same proposal still present in a finalized Pocket account. Each crank reads the pocket's current proposal before reconciling its saved attempt. When the same expiry evidence holds but the finalized Pocket account no longer contains the attempt's proposal (the owner executed or cancelled it first, a new proposal replaced it, or provider status history for our own execution was pruned), the packet can never land and its outcome stays unknown. The attempt is then closed as `superseded`: it is never reported as executed, its fee stays counted against the cumulative cap, it stops occupying a crank admission slot, and the pocket's next due proposal gets a new packet. Until expiry is proven, an attempt for a changed proposal keeps blocking that pocket because it could still land. Conflicting, stale or missing evidence retains the old attempt. The newest processed, confirmed and finalized slots seen are kept apart, because a finalized answer always trails a processed one; each answer is compared only with the floor for its own commitment. At most three packets are prepared for a proposal, with a new conservative reservation for each; unused reservations are not automatically refunded. After that the watcher leaves the proposal alone and logs one JSON line per start, `{"event":"watcher_crank_given_up","pocket":...,"changeId":...}`; anyone can still execute the change. Pockets take turns: the one that has waited longest since its last try comes first, so changes that keep failing cannot use up every tick. A finalized execution failure stops automatic retries of that proposal and requires operator investigation. Journal `confirmed` means signature inclusion is observed, not a successful owner alert; finalized failure has its own `failed` state. Do not delete records, switch database paths or restore old copies to reset spending. Backup rollback/reconciliation and coordinated key/payer rotation remain release work.

SIGINT/SIGTERM stops admission and waits for the active tick before closing storage and transport, with a 30-second forced-stop deadline. A forced exit leaves saved packets for reconciliation. `/ready` is 200 only for a current owner whose last completed scan and observed head advance are both under 30 seconds old, with no polling error or drain, and with no alert that has waited 5 minutes or longer. Catch-up, a stale head, an old undelivered alert and storage failure return 503. The bodies of `/health` and `/ready` hold `ready`, `lastError`, `catchingUp`, `pendingTransactions`, `appliedThroughSlot`, `undeliveredAlerts`, `oldestUndeliveredAt` and `alertsGivenUp`. `lastError` is null or one of this service's own messages; it never holds provider or receiver text. Alert an operator on the last three, because one refusing receiver no longer stops the watcher. `/health` is diagnostic liveness; neither endpoint proves user receipt, finalized history or successful crank settlement. Installed alerts, metrics, coordinated restore/rotation and hosted load/soak remain release gates. The candidate funded V2 watcher refuses known public mainnet/devnet genesis until a verified deployment migration is implemented.

## Unreadable transactions

The Solana runtime keeps about 10 KB of log per transaction and then writes the line `Log truncated`. Events after that line are lost. The watcher then works from the transaction itself: every instruction of a successful transaction has run, and its accounts name the pocket. For a proposed change it also reads the pocket account to learn the change's id and time. It uses them only if the pocket still holds the change proposed in that slot. If the change has been cancelled, executed or proposed again since, the alert leaves both out and says so; `executableFromSlot` always follows from the transaction. An alert made this way leaves out the values only the log held. If a fill's value is lost, the alert says so and is sent whatever the threshold.

If a Pocket transaction still cannot be read, for example because the RPC returns no metadata for it or its version is one the client library cannot parse, the watcher stops there. `lastError` in `/health` and `/ready` and the log name the signature and the reason. Later transactions wait; saved alerts still go out.

The same happens when the providers do not return a transaction at all, or not within 10 seconds each. One failed read says nothing about the transaction, so the watcher waits for three in a row. Then it first asks for a transaction that loaded before. If that one loads and the next read of the other one fails again, the watcher names the other one: `reading it failed 4 times in a row, although the RPC answers requests for others`. If neither loads, the provider is at fault and no transaction is named. `lastError` is then `watcher progress failed; preserving durable work`, as it is when the list of signatures cannot be read. In both cases the watcher keeps trying and goes on by itself once the read succeeds.

To go on past a transaction that is named:

1. Try another provider, or a node of your own started with a larger `--log-messages-bytes-limit`.
2. Check for a newer watcher if the message says the instruction or version is unknown.
3. Otherwise put the transaction's complete log, from a source you trust, in a JSON file: an object of signature to the list of every log line, `{ "<signature>": ["Program <id> invoke [1]", "..."] }`. An empty list says that you checked the transaction and nobody needs an alert for it. Set `WATCHER_LOG_OVERRIDES_PATH` to the file and restart. Each use is logged. Remove it once the watcher has caught up.

A supplied log is trusted. A wrong one sends a wrong alert or hides a real one.

## Verification

Focused tests additionally cover foreign transactions, cut and missing logs, supplied logs, one refused alert beside others, retry delays, a full outbox with and without an alert that can be given up, dropped and expired crank packets with separate commitment floors, repeated/missing pages, bounded pagination restart, actual SQLite rollback, stable IDs after a real HTTP receiver loses its reply, a child exit after a partial durable acknowledgment, competing state owners, cross-scope ciphertext substitution, readiness and actual Unix receiver-drain/restart. Actual initializer/startup tests cover both observer and funded mode, independent pins, fresh-payer provisioning, lost state/schema/checkpoint/spending refusal and retained delivery/fee history. Tests also cover identical packets after lost/substituted acknowledgments, abrupt child exit after durable preparation, competing journal handles, atomic write failure, persistent fee caps, expiry evidence, superseded attempts after an owner execution or a replaced proposal (closed only after proven expiry, fee retained, next proposal cranked), packet instruction validation, both timelock waits, a change proposed again, exhausted and failing changes ahead of a good one, active-work drain, scope refusal, backlog/restart, redirect refusal, streaming-response cleanup and import side effects. The service-process RPC drill starts the compiled watcher against wrong-chain/failing synthetic providers and verifies fallback, required funded configuration and private logs.

Further tests cover transactions that are listed late, load slowly or never load, answers that are too large, and a scan in parts.

After building programs, circuits and the E2E dependency graph, run:

```sh
WATCHER_DRILL=1 bash scripts/localnet-e2e.sh
```

The disposable validator starts beyond slot 216,000 and uses an explicitly synthetic mature pending account, to test real compiled-program execution without waiting 24 hours and 216,000 slots. Two more accounts each have one of the two waits still to come; they must remain untouched, and the watcher must pay nothing for them. This genesis state does not claim to prove owner consent. Separately, the ordinary E2E pocket uses real owner proofs to propose, revoke and cancel. The drill drops a crank acceptance reply at both the provider and watcher boundaries, checks identical fallback bytes, restarts the journal and compares the reservation with the actual payer debit. It also verifies actual PocketV4 trade alerts, fails execution-notification delivery and verifies recovery without a duplicate paid attempt or false execution alert. No public-chain upgrade or live-user notification is part of this test.
