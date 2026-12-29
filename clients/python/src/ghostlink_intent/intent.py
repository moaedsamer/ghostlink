"""Canonical GhostLink intent encoding, SHA-256 hashing, and Ed25519 session signing.

Layout (179 bytes), matching ``packages/common/src/intent.ts`` and
``programs/verifier/src/intent.rs``:
  "ghostlink:intent:v1" (19 ASCII bytes)
  pocket        32 bytes
  nonce         u64 LE
  in_mint       32 bytes
  in_max        u64 LE
  out_mint      32 bytes
  out_min       u64 LE
  deadline_slot u64 LE
  policy_hash   32 bytes

This module only ever handles Ed25519 session keys, never an owner's identity secret.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

INTENT_TAG = b"ghostlink:intent:v1"
INTENT_BYTES_LENGTH = 179
_MAX_U64 = (1 << 64) - 1


def _expect_bytes32(value: bytes, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != 32:
        raise ValueError(f"{name} must be 32 bytes, got {len(raw)}")
    return raw


def _u64_le(value: int, name: str) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < 0 or value > _MAX_U64:
        raise ValueError(f"{name} out of u64 range: {value}")
    return struct.pack("<Q", value)


@dataclass(frozen=True, slots=True)
class Intent:
    """A GhostLink trade intent to be signed by a pocket's Ed25519 session key."""

    pocket: bytes
    nonce: int
    in_mint: bytes
    in_max: int
    out_mint: bytes
    out_min: int
    deadline_slot: int
    policy_hash: bytes


@dataclass(frozen=True, slots=True)
class SignedIntent:
    """An intent together with its canonical SHA-256 hash and Ed25519 signature."""

    intent: Intent
    hash: bytes
    signature: bytes
    session_key: bytes


class SessionKey:
    """An Ed25519 session key used by a bot backend to sign GhostLink intents."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private_key = private_key
        self._public_key_bytes = private_key.public_key().public_bytes(
            encoding=Encoding.Raw,
            format=PublicFormat.Raw,
        )

    @classmethod
    def from_seed(cls, seed: bytes) -> SessionKey:
        """Creates a session key from a 32-byte Ed25519 private seed."""
        raw = _expect_bytes32(seed, "session seed")
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    @classmethod
    def generate(cls) -> SessionKey:
        """Generates a fresh random Ed25519 session key."""
        return cls(Ed25519PrivateKey.generate())

    @property
    def public_key_bytes(self) -> bytes:
        """The 32-byte raw Ed25519 public key."""
        return self._public_key_bytes

    def sign_hash(self, digest: bytes) -> bytes:
        """Signs a 32-byte intent hash and returns the 64-byte Ed25519 signature."""
        raw = _expect_bytes32(digest, "intent hash")
        return self._private_key.sign(raw)

    def sign_intent(self, intent: Intent) -> SignedIntent:
        """Hashes ``intent`` and signs the digest with this session key."""
        digest = intent_hash(intent)
        return SignedIntent(
            intent=intent,
            hash=digest,
            signature=self.sign_hash(digest),
            session_key=self._public_key_bytes,
        )


def intent_bytes(intent: Intent) -> bytes:
    """Encodes ``intent`` into its exact 179-byte canonical representation."""
    encoded = b"".join(
        (
            INTENT_TAG,
            _expect_bytes32(intent.pocket, "pocket"),
            _u64_le(intent.nonce, "nonce"),
            _expect_bytes32(intent.in_mint, "in_mint"),
            _u64_le(intent.in_max, "in_max"),
            _expect_bytes32(intent.out_mint, "out_mint"),
            _u64_le(intent.out_min, "out_min"),
            _u64_le(intent.deadline_slot, "deadline_slot"),
            _expect_bytes32(intent.policy_hash, "policy_hash"),
        )
    )
    assert len(encoded) == INTENT_BYTES_LENGTH
    return encoded


def intent_hash(intent: Intent) -> bytes:
    """Computes SHA-256 over the canonical bytes of ``intent``."""
    return hashlib.sha256(intent_bytes(intent)).digest()


def sign_intent(intent: Intent, session_key: SessionKey | bytes) -> SignedIntent:
    """Signs ``intent`` with an Ed25519 ``SessionKey`` or raw 32-byte seed."""
    signer = session_key if isinstance(session_key, SessionKey) else SessionKey.from_seed(session_key)
    return signer.sign_intent(intent)


def verify_intent_signature(intent: Intent, signature: bytes, public_key: bytes) -> bool:
    """Verifies a 64-byte Ed25519 signature over ``intent_hash(intent)``."""
    if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
        return False
    if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes(public_key))
        key.verify(bytes(signature), intent_hash(intent))
        return True
    except (InvalidSignature, ValueError):
        return False
