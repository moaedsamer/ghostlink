# Watcher Alerts Example (Telegram)

A small HTTP receiver that accepts JSON alerts from `services/watcher` (`NOTIFY_WEBHOOK`) and forwards a short, readable message to a Telegram chat.

- Answers `200` only after Telegram accepts the message (`502` on failure so the watcher retries).
- Deduplicates repeated deliveries with the same `eventId`.
- Requires an unguessable `WEBHOOK_PATH` (at least 16 characters, starting with `/`) and rejects requests to any other path with `404`.
- Notes in every forwarded message that confirmed observations are provisional warnings, not proof of finality, and includes the transaction signature.
- Reads `TELEGRAM_BOT_TOKEN` from the environment and never logs it.

## Run

```bash
WEBHOOK_PATH="/webhook/$(openssl rand -hex 16)" \
TELEGRAM_BOT_TOKEN="<bot-token>" \
TELEGRAM_CHAT_ID="<chat-id>" \
PORT=8795 \
  pnpm --filter @ghostlink/example-watcher-alerts start
```

Point `services/watcher`'s `NOTIFY_WEBHOOK` at the HTTPS reverse-proxy URL for `WEBHOOK_PATH`.

## Test

```bash
pnpm --filter @ghostlink/example-watcher-alerts typecheck
pnpm --filter @ghostlink/example-watcher-alerts test
```
