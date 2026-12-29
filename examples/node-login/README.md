# Plain Node.js Sign-In Example

A minimal plain Node.js HTTP backend showing the four server routes needed for "Continue with GhostLink", without Next.js or any web framework:

- `POST /api/ghostlink/nonce` — issues a single-use 32-byte challenge nonce.
- `POST /api/ghostlink/verify` — checks `Origin`, enforces a 16 KiB body cap, verifies the session-key signature over the nonce and the Groth16 login proof against your RPC and indexer, consumes the nonce, and sets an `HttpOnly` session cookie.
- `GET /api/me` — returns `{ signedIn: true, appId }` for the signed-in session (or `401`).
- `POST /api/ghostlink/sign-out` — deletes the session and clears the cookie.

## Run

```bash
SITE_ORIGIN="http://localhost:3002" \
GHOSTLINK_INDEXER_URL="http://127.0.0.1:8787" \
GHOSTLINK_RPC_URL="http://127.0.0.1:8899" \
PORT=3002 \
  pnpm --filter @ghostlink/example-node-login start
```

## Test

```bash
pnpm --filter @ghostlink/example-node-login typecheck
pnpm --filter @ghostlink/example-node-login test
```
