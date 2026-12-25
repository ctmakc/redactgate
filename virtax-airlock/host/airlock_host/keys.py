"""Seal keys and receipts, all derived from one master key.

Every worker runs its own copy of the host service, and a machine may wake on another
worker than the one it slept on. So nothing about a seal is stored: the key of a seal is
derived from the master key, the machine and the seal's number, and any copy of the service
that has the master key (it comes from a virtax secret store) can derive it again.
"""

from __future__ import annotations

import base64
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from hashlib import sha256
from typing import Any

from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SEAL_ID = re.compile(r"^[0-9a-f]{24}$")


def new_seal_id() -> str:
    return secrets.token_hex(12)


def _derive(master: bytes, purpose: str, *parts: str) -> bytes:
    # Length-prefixed, so no two lists of parts run together into the same info.
    info = b"airlock-v1" + b"".join(len(p.encode()).to_bytes(4, "big") + p.encode() for p in (purpose, *parts))
    return HKDF(algorithm=SHA256(), length=32, salt=None, info=info).derive(master)


@dataclass(frozen=True, slots=True)
class Keys:
    master: bytes

    def __post_init__(self) -> None:
        if len(self.master) < 32:
            raise ValueError("the master key must be at least 32 bytes")

    @classmethod
    def from_text(cls, text: str) -> Keys:
        """A master key as `openssl rand -hex 32` writes it."""
        try:
            return cls(bytes.fromhex(text.strip()))
        except ValueError as error:
            raise ValueError("AIRLOCK_MASTER_KEY must be 64 or more hex digits") from error

    def seal(self, machine: str, seal: str) -> bytes:
        if not SEAL_ID.match(seal):
            raise ValueError("not a seal")
        return _derive(self.master, "seal", machine, seal)

    def salt(self, machine: str, seal: str) -> bytes:
        """The salt of a seal's fingerprints. It stays in the machine while the key must not, so
        it says nothing of the key."""
        return _derive(self.master, "salt", machine, seal)[:16]

    def ledger(self) -> bytes:
        return _derive(self.master, "ledger")

    def sign(self, claims: dict[str, Any]) -> str:
        body = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()
        return f"{_text(body)}.{self._mac(body)}"

    def read(self, receipt: str) -> dict[str, Any] | None:
        """The claims of a receipt this master key signed; None for anything else."""
        said, _, mac = receipt.partition(".")
        try:
            body = base64.urlsafe_b64decode(said + "=" * (-len(said) % 4))
        except ValueError:
            return None
        if not hmac.compare_digest(mac.encode(), self._mac(body).encode()):
            return None
        return json.loads(body)

    def _mac(self, body: bytes) -> str:
        return _text(hmac.new(_derive(self.master, "receipt"), body, sha256).digest())


def _text(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")
