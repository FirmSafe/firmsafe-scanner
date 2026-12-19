"""Volatile pseudonymization and bot detection.

Account names and commit SHAs are turned into keyed hashes with a random
per-process key. Neither the key nor any raw identifier is written to disk.
"""

from __future__ import annotations

import hashlib
import hmac
import os

_BOT_SUFFIX = "[bot]"
_BOT_USER_TYPE = "bot"


class EphemeralPseudonymizer:
    """Per-process HMAC pseudonymizer. The key lives only in this object.

    A resumed checkpoint passes its checkpoint-scoped key so tokens of partial
    results keep the same identity across the two processes. Outside a
    checkpoint the key is generated with ``os.urandom(32)`` and discarded at
    exit.
    """

    __slots__ = ("_key",)

    def __init__(self, *, key: bytes | None = None) -> None:
        if key is None:
            self._key = os.urandom(32)
        else:
            if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
                raise ValueError("pseudonymizer key must be 32 bytes")
            self._key = bytes(key)

    def token(self, raw: str) -> str:
        """Return the HMAC-SHA256 token for a login or SHA. Never store the input."""
        if not isinstance(raw, str):
            raise TypeError("pseudonymizer input must be a string")
        digest = hmac.new(self._key, raw.strip().lower().encode("utf-8"), hashlib.sha256)
        return digest.hexdigest()

    def checkpoint_key(self) -> bytes:
        """Return the key for a checkpoint file; never include it in an export."""
        return self._key

    def __repr__(self) -> str:
        return "EphemeralPseudonymizer(<key redacted>)"


def is_bot_account(
    login: str, user_type: str | None, configured_bots: tuple[str, ...]
) -> bool:
    """True for GitHub App bots, ``name[bot]`` accounts and configured bot authors."""
    normalized = login.strip().lower() if isinstance(login, str) else ""
    kind = user_type.strip().lower() if isinstance(user_type, str) else ""
    if kind == _BOT_USER_TYPE:
        return True
    if normalized.endswith(_BOT_SUFFIX):
        return True
    return normalized in {str(bot).strip().lower() for bot in configured_bots}
