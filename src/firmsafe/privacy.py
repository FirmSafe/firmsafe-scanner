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
    """Per-process HMAC pseudonymizer. The key lives only in this object."""

    __slots__ = ("_key",)

    def __init__(self) -> None:
        self._key = os.urandom(32)

    def token(self, raw: str) -> str:
        """Return the HMAC-SHA256 token for a login or SHA. Never store the input."""
        if not isinstance(raw, str):
            raise TypeError("pseudonymizer input must be a string")
        digest = hmac.new(self._key, raw.strip().lower().encode("utf-8"), hashlib.sha256)
        return digest.hexdigest()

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
