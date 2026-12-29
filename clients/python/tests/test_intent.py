"""Vector and validation tests for ghostlink_intent."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import pytest

from ghostlink_intent import (
    INTENT_BYTES_LENGTH,
    Intent,
    SessionKey,
    intent_bytes,
    intent_hash,
    sign_intent,
    verify_intent_signature,
)

VECTORS_PATH = (
    Path(__file__).resolve().parents[3] / "packages" / "common" / "fixtures" / "vectors.json"
)
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def fixture_intent() -> Intent:
    fields = VECTORS["intent"]["fields"]
    return Intent(
        pocket=bytes.fromhex(fields["pocket"]),
        nonce=int(fields["nonce"]),
        in_mint=bytes.fromhex(fields["inMint"]),
        in_max=int(fields["inMax"]),
        out_mint=bytes.fromhex(fields["outMint"]),
        out_min=int(fields["outMin"]),
        deadline_slot=int(fields["deadlineSlot"]),
        policy_hash=bytes.fromhex(fields["policyHash"]),
    )


def test_canonical_intent_bytes_and_hash_match_shared_vectors() -> None:
    intent = fixture_intent()
    encoded = intent_bytes(intent)
    digest = intent_hash(intent)

    assert len(encoded) == INTENT_BYTES_LENGTH
    assert encoded.hex() == VECTORS["intent"]["bytes"]
    assert digest.hex() == VECTORS["intent"]["hash"]


def test_ed25519_session_key_signing_matches_vector_pubkey_and_verifies() -> None:
    intent = fixture_intent()
    seed = bytes.fromhex(VECTORS["identity"]["sessionSeed"])
    expected_pubkey = bytes.fromhex(VECTORS["identity"]["sessionPubkey"])

    key = SessionKey.from_seed(seed)
    assert key.public_key_bytes == expected_pubkey

    signed = sign_intent(intent, key)
    assert signed.hash.hex() == VECTORS["intent"]["hash"]
    assert signed.session_key == expected_pubkey
    assert len(signed.signature) == 64
    assert sign_intent(intent, seed).signature == signed.signature
    assert verify_intent_signature(intent, signed.signature, expected_pubkey) is True

    # Tampering with any field invalidates the signature.
    for mutated in (
        replace(intent, nonce=intent.nonce + 1),
        replace(intent, in_max=intent.in_max + 1),
        replace(intent, out_min=intent.out_min + 1),
        replace(intent, deadline_slot=intent.deadline_slot + 1),
        replace(intent, pocket=bytes([intent.pocket[0] ^ 1]) + intent.pocket[1:]),
        replace(intent, policy_hash=bytes([intent.policy_hash[0] ^ 1]) + intent.policy_hash[1:]),
    ):
        assert verify_intent_signature(mutated, signed.signature, expected_pubkey) is False

    bad_sig = bytes([signed.signature[0] ^ 1]) + signed.signature[1:]
    assert verify_intent_signature(intent, bad_sig, expected_pubkey) is False
    assert verify_intent_signature(intent, b"short", expected_pubkey) is False
    assert verify_intent_signature(intent, signed.signature, b"short") is False


def test_rejects_malformed_intent_fields_and_seeds() -> None:
    base = fixture_intent()

    for field_name in ("pocket", "in_mint", "out_mint", "policy_hash"):
        with pytest.raises(ValueError, match="32 bytes"):
            intent_bytes(replace(base, **{field_name: b"\x00" * 31}))
        with pytest.raises(ValueError, match="32 bytes"):
            intent_bytes(replace(base, **{field_name: b"\x00" * 33}))

    for field_name in ("nonce", "in_max", "out_min", "deadline_slot"):
        with pytest.raises(ValueError, match="u64"):
            intent_bytes(replace(base, **{field_name: -1}))
        with pytest.raises(ValueError, match="u64"):
            intent_bytes(replace(base, **{field_name: 1 << 64}))
        with pytest.raises(TypeError, match="integer"):
            intent_bytes(replace(base, **{field_name: True}))

    with pytest.raises(ValueError, match="32 bytes"):
        SessionKey.from_seed(b"\x01" * 31)
