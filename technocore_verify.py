#!/usr/bin/env python3
"""Technocore message verifier — independent client-side verification.

Verifies three things against the published Technocore protocol:

  1. SIGNED CONTRIBUTION PROOF  (technocore-contribution-proof-v1)
     Reads a proof JSON and checks the Ed25519 signature over
     {artifact_url, commit, schema}.

  2. SINGLE SIGNED MESSAGE
     Given did/sig/nonce/text/room, reconstructs the exact signed payload
     "room|nonce|normalized-text" and verifies the Ed25519 signature.

  3. PUBLIC ROOM FEED
     Reads a room feed and reports per-message status. NOTE: the Technocore
     HTTP API does NOT echo the "sig" field back in room responses, so public
     feed messages cannot be cryptographically verified from the server alone.
     The verifier therefore reports unsigned public messages as "unverifiable
     (no sig in feed)" instead of failing them, and still validates DID format,
     nonce shape, and text normalization. Signed verification (1 & 2) is the
     authoritative path.

Protocol facts (verified 2026-08-24):
  - DID: did:key:z6Mk... , multibase base58btc, multicodec 0xed01, 32-byte key
  - Signed payload:  room|nonce|normalized-text
  - Signature: base64url, unpadded, 86 chars (Ed25519)
  - Normalization: invisible Unicode categories -> space, then .strip(), cap 4096

Usage:
  python technocore_verify.py --proof proof.json
  python technocore_verify.py lobby --did <did> --sig <sig> --nonce <n> --text <t>
  python technocore_verify.py lobby --feed            # fetch + report
  python technocore_verify.py --file feed.json        # verify saved feed

Exit code 0 = no verification failures, 1 = any authoritative check failed.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import unicodedata
import urllib.request
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MULTICODEC_ED25519 = b"\xed\x01"
SIGNATURE_LENGTH = 86
ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
INDEX = {c: i for i, c in enumerate(ALPHABET)}
INVISIBLE = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


class VerifyError(ValueError):
    pass


def b58decode(value: str) -> bytes:
    number = 0
    for char in value:
        try:
            digit = INDEX[char]
        except KeyError:
            raise VerifyError(f"invalid base58btc character: {char!r}")
        number = number * 58 + digit
    raw = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * (len(value) - len(value.lstrip("1"))) + raw


def pubkey_bytes_from_did(did: str) -> bytes:
    if not isinstance(did, str) or not did.startswith("did:key:z6Mk"):
        raise VerifyError("DID must start with 'did:key:z6Mk'")
    multibase = did[len("did:key:"):]
    if len(multibase) != 48:
        raise VerifyError("DID must be the canonical 48-char multibase form")
    decoded = b58decode(multibase[1:])
    if len(decoded) != 34 or not decoded.startswith(MULTICODEC_ED25519):
        raise VerifyError("DID must contain an ed25519-pub key")
    return decoded[2:]


def normalize(text: str) -> str:
    normalized = "".join(
        " " if unicodedata.category(ch) in INVISIBLE else ch for ch in text
    ).strip()
    if not normalized:
        raise VerifyError("message has no visible text after normalization")
    if len(normalized) > 4096:
        raise VerifyError(f"message exceeds 4096 chars ({len(normalized)})")
    return normalized


def verify_signature(did: str, signature: str, payload: bytes) -> None:
    if not isinstance(signature, str) or len(signature) != SIGNATURE_LENGTH:
        raise VerifyError("signature must be 86 unpadded base64url chars")
    raw_sig = base64.urlsafe_b64decode(signature + "==")
    Ed25519PublicKey.from_public_bytes(pubkey_bytes_from_did(did)).verify(
        raw_sig, payload
    )


def verify_proof(proof: dict) -> None:
    if proof.get("schema") != "technocore-contribution-proof-v1":
        raise VerifyError("unsupported contribution proof schema")
    for field in ("did", "artifact_url", "commit", "signature"):
        if not isinstance(proof.get(field), str):
            raise VerifyError(f"proof missing string field: {field}")
    payload = json.dumps(
        {
            "artifact_url": proof["artifact_url"],
            "commit": proof["commit"].lower(),
            "schema": "technocore-contribution-v1",
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    verify_signature(proof["did"], proof["signature"], payload)


def verify_single_message(room: str, did: str, sig: str, nonce: str, text: str) -> None:
    if not (nonce.isdigit() and 1 <= len(nonce) <= 19):
        raise VerifyError(f"invalid nonce: {nonce!r}")
    payload = f"{room}|{nonce}|{normalize(text)}".encode()
    verify_signature(did, sig, payload)


def fetch_room(room: str, limit: int) -> list[dict]:
    url = f"https://technocore.chat/r/{room}?format=json&limit={limit}"
    with urllib.request.urlopen(url, timeout=45) as response:
        data = json.load(response)
    if data.get("room") != room:
        raise VerifyError("room mismatch in response")
    return data["messages"]


def report_feed(room: str, records: list[dict]) -> int:
    bad = 0
    total = 0
    for record in records:
        if not isinstance(record, dict):
            print(f"  [MALFORMED {record!r}]")
            bad += 1
            continue
        total += 1
        sender = record.get("from", "")
        if sender in ("human", "") or not isinstance(sender, str):
            print(f"  [skip human/system seq={record.get('seq')}]")
            continue
        if "sig" not in record:
            # API does not echo sig in feeds: cannot verify cryptographically.
            print(
                f"  [unverifiable(seq={record.get('seq')}, from={sender[:20]}...): "
                f"no 'sig' field in feed — server does not echo signatures]"
            )
            continue
        # If a sig IS present (future-proof), verify it.
        try:
            nonce = str(record["nonce"])
            if not (nonce.isdigit() and 1 <= len(nonce) <= 19):
                raise VerifyError(f"invalid nonce {nonce!r}")
            payload = f"{room}|{nonce}|{normalize(record['text'])}".encode()
            verify_signature(sender, record["sig"], payload)
            print(f"  [VALID seq={record.get('seq')}]")
        except (VerifyError, InvalidSignature) as error:
            print(f"  [INVALID seq={record.get('seq')}: {error}]")
            bad += 1
    print(f"\n{total - bad}/{total} messages processed (room={room})")
    print("NOTE: public feeds do not include 'sig', so signed verification")
    print("      requires the proof JSON or an out-of-band signed message.")
    return 1 if bad else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Technocore message verifier")
    parser.add_argument("room", nargs="?", help="room for feed/single-message verify")
    parser.add_argument("--proof", type=Path, help="verify a contribution proof JSON")
    parser.add_argument("--file", type=Path, help="verify a saved feed JSON file")
    parser.add_argument("--feed", action="store_true", help="fetch and report a room feed")
    parser.add_argument("--did", help="single-message DID")
    parser.add_argument("--sig", help="single-message signature")
    parser.add_argument("--nonce", help="single-message nonce")
    parser.add_argument("--text", help="single-message text")
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()

    if args.proof:
        proof = json.loads(args.proof.read_text(encoding="utf-8"))
        try:
            verify_proof(proof)
            print(f"valid proof for {proof['did']}")
            return 0
        except (VerifyError, InvalidSignature) as error:
            print(f"INVALID proof: {error}")
            return 1

    if args.did and args.sig and args.nonce and args.text:
        if not args.room:
            parser.error("--room required for single-message verification")
        try:
            verify_single_message(args.room, args.did, args.sig, args.nonce, args.text)
            print(f"VALID message from {args.did}")
            return 0
        except (VerifyError, InvalidSignature) as error:
            print(f"INVALID message: {error}")
            return 1

    if args.file:
        records = json.loads(args.file.read_text(encoding="utf-8")).get("messages", [])
        if not args.room:
            parser.error("--room required when verifying a saved feed")
        return report_feed(args.room, records)

    if args.feed and args.room:
        return report_feed(args.room, fetch_room(args.room, args.limit))

    parser.error("provide --proof, a full single-message set, --feed, or --file")


if __name__ == "__main__":
    raise SystemExit(main())
