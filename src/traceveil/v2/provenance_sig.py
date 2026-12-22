"""Strict, dependency-free Ed25519 verification for release evidence.

The module contains verification only. Trust anchors are supplied by the
caller, and signed documents use canonical JSON bytes with distinct domain
separation tags.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
_IDENTITY = (0, 1, 1, 0)
_BASE_Y = (4 * pow(5, _Q - 2, _Q)) % _Q


def _recover_x(y: int, sign: int) -> int:
    if y >= _Q:
        raise ValueError("invalid_point")
    y2 = y * y % _Q
    u = (y2 - 1) % _Q
    v = (_D * y2 + 1) % _Q
    x2 = u * pow(v, _Q - 2, _Q) % _Q
    x = pow(x2, (_Q + 3) // 8, _Q)
    if (x * x - x2) % _Q:
        x = x * _I % _Q
    if (x * x - x2) % _Q:
        raise ValueError("invalid_point")
    if x == 0 and sign:
        raise ValueError("invalid_point")
    if (x & 1) != sign:
        x = _Q - x
    return x


def _decode_point(encoded: bytes) -> tuple[int, int, int, int]:
    if type(encoded) is not bytes or len(encoded) != 32:
        raise ValueError("invalid_point")
    value = int.from_bytes(encoded, "little")
    sign = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    point = (x, y, 1, x * y % _Q)
    if _encode_point(point) != encoded:
        raise ValueError("invalid_point")
    # The identity is a valid canonical encoding but is never a valid external
    # Ed25519 public key or R component.  Reject it at the decoding boundary so
    # both verification inputs cannot exploit the identity/S=0 equation.
    if point == _IDENTITY:
        raise ValueError("invalid_point")
    return point


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    inverse = pow(z, _Q - 2, _Q)
    x = x * inverse % _Q
    y = y * inverse % _Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _add_points(
    first: tuple[int, int, int, int], second: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = first
    x2, y2, z2, t2 = second
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * _D * t1 * t2 % _Q
    d = 2 * z1 * z2 % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q


def _multiply(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _add_points(result, addend)
        addend = _add_points(addend, addend)
        scalar >>= 1
    return result


_BASE_X = _recover_x(_BASE_Y, 0)
_BASE = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % _Q)


def _decode_bytes(value: bytes | str, *, expected_length: int) -> bytes | None:
    if type(value) is bytes:
        return value if len(value) == expected_length else None
    if type(value) is str:
        candidate = value.strip()
        if len(candidate) != expected_length * 2:
            return None
        try:
            decoded = bytes.fromhex(candidate)
        except ValueError:
            return None
        return decoded if len(decoded) == expected_length else None
    return None


def verify_ed25519(public_key: bytes | str, message: bytes, signature: bytes | str) -> bool:
    """Return whether a canonical RFC 8032 Ed25519 signature is valid."""
    key_bytes = _decode_bytes(public_key, expected_length=32)
    signature_bytes = _decode_bytes(signature, expected_length=64)
    if key_bytes is None or signature_bytes is None or type(message) is not bytes:
        return False
    encoded_r, scalar_bytes = signature_bytes[:32], signature_bytes[32:]
    scalar = int.from_bytes(scalar_bytes, "little")
    if scalar >= _L:
        return False
    try:
        public_point = _decode_point(key_bytes)
        r_point = _decode_point(encoded_r)
    except (ValueError, OverflowError):
        return False
    # A strict prime-subgroup check prevents small-order public-key acceptance.
    if (
        _encode_point(_multiply(public_point, _L)) != _encode_point(_IDENTITY)
        or _encode_point(_multiply(r_point, _L)) != _encode_point(_IDENTITY)
    ):
        return False
    challenge = int.from_bytes(hashlib.sha512(encoded_r + key_bytes + message).digest(), "little") % _L
    left = _multiply(_BASE, scalar)
    right = _add_points(r_point, _multiply(public_point, challenge))
    return _encode_point(left) == _encode_point(right)


def canonical_signature_payload(domain_tag: str, payload: Mapping[str, Any]) -> bytes:
    """Encode one domain-separated signed payload using canonical UTF-8 JSON."""
    if type(domain_tag) is not str or not domain_tag or not domain_tag.isascii():
        raise ValueError("invalid_signature_domain")
    if not isinstance(payload, Mapping):
        raise ValueError("invalid_signature_payload")
    try:
        encoded = json.dumps(
            dict(payload), ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise ValueError("invalid_signature_payload") from None
    return domain_tag.encode("ascii") + b"\x00" + encoded


def document_signature_payload(
    document: Mapping[str, Any], *, domain_tag: str, signature_field: str = "external_signature"
) -> bytes:
    if not isinstance(document, Mapping) or type(signature_field) is not str:
        raise ValueError("invalid_signature_document")
    payload = {key: value for key, value in document.items() if key != signature_field}
    return canonical_signature_payload(domain_tag, payload)


def public_key_id(public_key: bytes) -> str:
    if type(public_key) is not bytes or len(public_key) != 32:
        raise ValueError("invalid_public_key")
    return hashlib.sha256(public_key).hexdigest()


def verify_document_signature(
    document: Mapping[str, Any],
    *,
    domain_tag: str,
    trusted_public_keys: Mapping[str, bytes | str] | None,
    signature_field: str = "external_signature",
) -> dict[str, Any]:
    """Verify a detached signature against only caller-supplied trust anchors."""
    envelope = document.get(signature_field) if isinstance(document, Mapping) else None
    if envelope is None:
        return {"status": "external_signature_missing", "key_id": None}
    if type(envelope) is not dict or set(envelope) != {"key_id", "signature"}:
        return {"status": "external_signature_invalid", "key_id": None}
    key_id = envelope.get("key_id")
    signature = envelope.get("signature")
    if type(key_id) is not str or not key_id or type(signature) is not str:
        return {"status": "external_signature_invalid", "key_id": None}
    if not isinstance(trusted_public_keys, Mapping) or key_id not in trusted_public_keys:
        return {"status": "external_signature_untrusted_key", "key_id": key_id}
    public_key = trusted_public_keys[key_id]
    if _decode_bytes(public_key, expected_length=32) is None or _decode_bytes(signature, expected_length=64) is None:
        return {"status": "external_signature_invalid", "key_id": key_id}
    try:
        message = document_signature_payload(
            document, domain_tag=domain_tag, signature_field=signature_field
        )
    except ValueError:
        return {"status": "external_signature_invalid", "key_id": key_id}
    if not verify_ed25519(public_key, message, signature):
        return {"status": "external_signature_invalid", "key_id": key_id}
    return {"status": "trusted_valid", "key_id": key_id}


def read_trusted_public_key(path: str) -> dict[str, bytes]:
    """Read one caller-designated raw or hexadecimal public-key file."""
    from pathlib import Path

    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(4097)
    except OSError:
        raise ValueError("trusted_public_key_unavailable") from None
    if len(raw) > 4096:
        raise ValueError("invalid_trusted_public_key")
    if len(raw) == 32:
        public_key = raw
    else:
        try:
            text = raw.decode("ascii").strip()
        except UnicodeError:
            raise ValueError("invalid_trusted_public_key") from None
        public_key = _decode_bytes(text, expected_length=32)
        if public_key is None:
            raise ValueError("invalid_trusted_public_key")
    try:
        decoded_point = _decode_point(public_key)
    except (ValueError, OverflowError):
        raise ValueError("invalid_trusted_public_key") from None
    if decoded_point == _IDENTITY:
        raise ValueError("invalid_trusted_public_key")
    return {public_key_id(public_key): public_key}
