"""Ephemeral Ed25519 signing fixtures used only by the test process."""

from __future__ import annotations

import hashlib
import os
from typing import Any

from traceveil.v2.provenance_sig import (
    _BASE,
    _L,
    _encode_point,
    _multiply,
    document_signature_payload,
    public_key_id,
)


def ephemeral_keypair() -> tuple[bytes, bytes]:
    seed = os.urandom(32)
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 63
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    return _encode_point(_multiply(_BASE, scalar)), seed


def sign_document(document: dict[str, Any], *, domain_tag: str, seed: bytes) -> dict[str, Any]:
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 63
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    public_key = _encode_point(_multiply(_BASE, scalar))
    message = document_signature_payload(document, domain_tag=domain_tag)
    nonce = int.from_bytes(hashlib.sha512(digest[32:] + message).digest(), "little") % _L
    encoded_r = _encode_point(_multiply(_BASE, nonce))
    challenge = int.from_bytes(
        hashlib.sha512(encoded_r + public_key + message).digest(), "little"
    ) % _L
    signature = encoded_r + ((nonce + challenge * scalar) % _L).to_bytes(32, "little")
    return {**document, "external_signature": {"key_id": public_key_id(public_key), "signature": signature.hex()}}


def trust_map(public_key: bytes) -> dict[str, bytes]:
    return {public_key_id(public_key): public_key}
