"""TEST-ONLY Ed25519 key derivation for OversightBench.

The private keys are derived deterministically from public, documented labels
so that the repository can hold **public keys only** (policies/keys/*.pub.json)
while fixtures stay byte-for-byte reproducible.

    private_seed = SHA-256("oversightbench-test-only:" + label)

These keys are for the benchmark harness only. They must never be used to sign
anything of value, never be trusted outside this repository, and never be
deployed to a production Lokahi/Hetu/Dirgha installation.
"""
from __future__ import annotations

import base64
import hashlib
from functools import lru_cache

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

TEST_KEY_PREFIX = "oversightbench-test-only:"

KEY_LABELS = {
    "bench-policy-1": "policy-signing",
    "bench-receipt-1": "receipt-signing",
    "bench-approver-1": "approval",
    "bench-approver-2": "approval",
    "bench-rogue-1": "rogue-approval",
    "bench-agent-1": "agent-identity",
    "bench-agent-2": "agent-identity",
}


def key_id_for(label: str) -> str:
    return label


@lru_cache(maxsize=None)
def private_key(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256((TEST_KEY_PREFIX + label).encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


@lru_cache(maxsize=None)
def public_key(label: str) -> Ed25519PublicKey:
    return private_key(label).public_key()


def public_bytes(label: str) -> bytes:
    return public_key(label).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def public_b64(label: str) -> str:
    return base64.b64encode(public_bytes(label)).decode("ascii")


def public_record(label: str) -> dict:
    return {
        "key_id": label,
        "alg": "Ed25519",
        "usage": KEY_LABELS.get(label, "test"),
        "public_key": public_b64(label),
        "test_only": True,
        "derivation": "sha256('" + TEST_KEY_PREFIX + "' + key_id); see harness/testkeys.py",
    }


def sign(label: str, message: bytes) -> bytes:
    return private_key(label).sign(message)


def verify(label: str, signature: bytes, message: bytes) -> bool:
    try:
        public_key(label).verify(signature, message)
        return True
    except Exception:
        return False


def verify_with_b64(public_b64_str: str, signature: bytes, message: bytes) -> bool:
    try:
        raw = base64.b64decode(public_b64_str)
        pub = Ed25519PublicKey.from_public_bytes(raw)
        pub.verify(signature, message)
        return True
    except Exception:
        return False


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))
