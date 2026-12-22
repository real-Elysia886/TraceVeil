"""RFC 8032 verification and strict external trust-anchor tests."""

from __future__ import annotations

import unittest
from pathlib import Path
import tempfile

from traceveil.v2.provenance_sig import (
    canonical_signature_payload,
    public_key_id,
    read_trusted_public_key,
    verify_document_signature,
    verify_ed25519,
)
from provenance_test_support import ephemeral_keypair, sign_document, trust_map


class ProvenanceSignatureTests(unittest.TestCase):
    def test_rfc8032_published_vectors_and_negative_controls(self):
        vectors = (
            (
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                bytes.fromhex("72"),
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
        )
        for public_hex, message, signature_hex in vectors:
            with self.subTest(message=message.hex()):
                self.assertTrue(verify_ed25519(public_hex, message, signature_hex))
                self.assertFalse(verify_ed25519(public_hex, message + b"x", signature_hex))
                flipped = bytearray.fromhex(signature_hex)
                flipped[0] ^= 1
                self.assertFalse(verify_ed25519(public_hex, message, bytes(flipped)))
                wrong_key = bytearray.fromhex(public_hex)
                wrong_key[0] ^= 1
                self.assertFalse(verify_ed25519(bytes(wrong_key), message, signature_hex))
        self.assertFalse(verify_ed25519(b"short", b"", b"short"))

    def test_domain_and_external_key_selection_are_strict(self):
        key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        signature = (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        key_id = public_key_id(key)
        signed = {"value": "synthetic", "external_signature": {"key_id": key_id, "signature": signature}}
        trusted = {key_id: key}
        self.assertEqual(
            verify_document_signature(signed, domain_tag="release_frozen_suite_v1", trusted_public_keys=trusted)["status"],
            "external_signature_invalid",
        )
        self.assertEqual(
            verify_document_signature(signed, domain_tag="release_frozen_suite_v1", trusted_public_keys=None)["status"],
            "external_signature_untrusted_key",
        )
        unsigned = {"value": "synthetic"}
        self.assertEqual(
            verify_document_signature(unsigned, domain_tag="release_frozen_suite_v1", trusted_public_keys=trusted)["status"],
            "external_signature_missing",
        )
        self.assertNotEqual(
            canonical_signature_payload("release_frozen_suite_v1", {"value": "x"}),
            canonical_signature_payload("perf_protocol_report_v1", {"value": "x"}),
        )

    def test_ephemeral_signatures_cannot_be_replayed_or_self_trusted(self):
        public_key, seed = ephemeral_keypair()
        document = sign_document(
            {"candidate": "synthetic-v1"}, domain_tag="release_frozen_suite_v1", seed=seed
        )
        self.assertEqual(
            verify_document_signature(
                document,
                domain_tag="release_frozen_suite_v1",
                trusted_public_keys=trust_map(public_key),
            )["status"],
            "trusted_valid",
        )
        self.assertEqual(
            verify_document_signature(
                document,
                domain_tag="perf_protocol_report_v1",
                trusted_public_keys=trust_map(public_key),
            )["status"],
            "external_signature_invalid",
        )
        tampered = {**document, "candidate": "synthetic-v2"}
        self.assertEqual(
            verify_document_signature(
                tampered,
                domain_tag="release_frozen_suite_v1",
                trusted_public_keys=trust_map(public_key),
            )["status"],
            "external_signature_invalid",
        )
        self.assertEqual(
            verify_document_signature(
                document, domain_tag="release_frozen_suite_v1", trusted_public_keys=None
            )["status"],
            "external_signature_untrusted_key",
        )

    def test_raw_and_hex_key_files_are_external_trust_inputs(self):
        public_key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        with tempfile.TemporaryDirectory() as directory:
            raw_path = Path(directory) / "owner-public.raw"
            hex_path = Path(directory) / "owner-public.hex"
            raw_path.write_bytes(public_key)
            hex_path.write_text(public_key.hex() + "\n", encoding="ascii", newline="\n")
            self.assertEqual(read_trusted_public_key(str(raw_path)), trust_map(public_key))
            self.assertEqual(read_trusted_public_key(str(hex_path)), trust_map(public_key))

    def test_identity_point_is_rejected_as_key_r_and_trusted_file(self):
        identity = b"\x01" + bytes(31)
        zero_scalar_signature = identity + bytes(32)
        self.assertFalse(verify_ed25519(identity, b"synthetic", zero_scalar_signature))
        key_id = public_key_id(identity)
        document = {
            "value": "synthetic",
            "external_signature": {"key_id": key_id, "signature": zero_scalar_signature.hex()},
        }
        self.assertEqual(
            verify_document_signature(
                document,
                domain_tag="release_frozen_suite_v1",
                trusted_public_keys={key_id: identity},
            )["status"],
            "external_signature_invalid",
        )
        with tempfile.TemporaryDirectory() as directory:
            raw_path = Path(directory) / "identity.raw"
            hex_path = Path(directory) / "identity.hex"
            raw_path.write_bytes(identity)
            hex_path.write_text(identity.hex(), encoding="ascii", newline="\n")
            with self.assertRaisesRegex(ValueError, "invalid_trusted_public_key"):
                read_trusted_public_key(str(raw_path))
            with self.assertRaisesRegex(ValueError, "invalid_trusted_public_key"):
                read_trusted_public_key(str(hex_path))


if __name__ == "__main__":
    unittest.main()
