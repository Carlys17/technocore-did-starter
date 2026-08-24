import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from technocore_agent import (
    IdentityError,
    did_from_private_key,
    message_payload,
    sign_bytes,
    verify_bytes,
)


class MessageSigningTests(unittest.TestCase):
    def setUp(self):
        self.private_key = Ed25519PrivateKey.generate()
        self.did = did_from_private_key(self.private_key)

        self.room = "technocore"
        self.nonce = "12345"
        self.text = "Hello Technocore"

        self.normalized, self.payload = message_payload(
            self.room,
            self.nonce,
            self.text,
        )
        self.signature = sign_bytes(self.private_key, self.payload)

    def test_valid_signature_is_accepted(self):
        verify_bytes(self.did, self.signature, self.payload)

    def test_modified_text_is_rejected(self):
        _, changed_payload = message_payload(
            self.room,
            self.nonce,
            "Modified message",
        )

        with self.assertRaises(IdentityError):
            verify_bytes(self.did, self.signature, changed_payload)

    def test_modified_room_is_rejected(self):
        _, changed_payload = message_payload(
            "different-room",
            self.nonce,
            self.text,
        )

        with self.assertRaises(IdentityError):
            verify_bytes(self.did, self.signature, changed_payload)

    def test_modified_nonce_is_rejected(self):
        _, changed_payload = message_payload(
            self.room,
            "99999",
            self.text,
        )

        with self.assertRaises(IdentityError):
            verify_bytes(self.did, self.signature, changed_payload)


if __name__ == "__main__":
    unittest.main()