"""Canonical GhostLink intent encoding, hashing, and Ed25519 session-key signing."""

from .intent import (
    INTENT_BYTES_LENGTH,
    INTENT_TAG,
    Intent,
    SessionKey,
    SignedIntent,
    intent_bytes,
    intent_hash,
    sign_intent,
    verify_intent_signature,
)

__all__ = [
    "INTENT_BYTES_LENGTH",
    "INTENT_TAG",
    "Intent",
    "SessionKey",
    "SignedIntent",
    "intent_bytes",
    "intent_hash",
    "sign_intent",
    "verify_intent_signature",
]
