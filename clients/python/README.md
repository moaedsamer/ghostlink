# GhostLink Python Intent Client

Small, dependency-light Python package for encoding GhostLink intents to their canonical 179-byte representation, computing the SHA-256 intent hash, and signing it with an Ed25519 session key.

> **Security boundary:** This client only ever handles delegated Ed25519 **session keys**. It never handles an owner's identity secret, wallet key, or owner-action proofs.

## Install

```bash
pip install -e clients/python
```

## Example

```python
from ghostlink_intent import Intent, SessionKey, sign_intent, verify_intent_signature

session_key = SessionKey.from_seed(bytes.fromhex("5a0dde54..."))  # 32-byte Ed25519 seed

intent = Intent(
    pocket=bytes.fromhex("05ca2608..."),       # 32-byte pocket PDA
    nonce=7,
    in_mint=bytes.fromhex("9ff5400c..."),      # 32-byte input mint
    in_max=25_000_000,
    out_mint=bytes.fromhex("f135b162..."),     # 32-byte output mint
    out_min=160_000_000,
    deadline_slot=123_456_900,
    policy_hash=bytes.fromhex("f60fb3c4..."),  # 32-byte policy hash
)

signed = sign_intent(intent, session_key)
assert verify_intent_signature(intent, signed.signature, signed.session_key)
print("intent hash:", signed.hash.hex())
print("signature:  ", signed.signature.hex())
```

## Tests

The test suite verifies canonical encoding, hashing, and Ed25519 signing against `packages/common/fixtures/vectors.json`:

```bash
pip install -e "clients/python[dev]"
pytest clients/python
```
