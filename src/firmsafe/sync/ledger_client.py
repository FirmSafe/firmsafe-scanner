"""Opt-in verified-receipt pusher for the FirmSafe Governance Ledger.

Standard library only. The ledger token is sent only to the configured
endpoint, never logged, echoed, stored or exported, and redirects are
refused so a token is never forwarded to another host. Only the verified
export bytes and the X-FirmSafe-SHA256 header are sent.
"""

from __future__ import annotations

import http.client
import math
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Mapping

from firmsafe.models import ApiBudgetError, PolicyConfigError

DEFAULT_TIMEOUT_SEC = 15.0
MAX_ENDPOINT_CHARS = 2048
MAX_TOKEN_CHARS = 512
MAX_RESPONSE_BYTES = 64 * 1024
USER_AGENT = "firmsafe/0.2.0"
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect, so the ledger token is never re-sent to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def build_opener() -> urllib.request.OpenerDirector:
    """The only opener the ledger client uses: no redirects, default TLS checks."""
    return urllib.request.build_opener(NoRedirect())


def normalize_endpoint(raw: object) -> str:
    """Validate and return a ledger endpoint URL without echoing invalid input."""
    if not isinstance(raw, str):
        raise PolicyConfigError("ledger endpoint must be an http(s) URL")
    endpoint = raw.strip()
    if (
        not endpoint
        or len(endpoint) > MAX_ENDPOINT_CHARS
        or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in endpoint)
    ):
        raise PolicyConfigError("ledger endpoint must be an http(s) URL")
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise PolicyConfigError("ledger endpoint must be an http(s) URL")
    if parsed.username is not None or parsed.password is not None:
        raise PolicyConfigError("ledger endpoint must not contain a user name or password")
    if parsed.query or parsed.fragment:
        raise PolicyConfigError("ledger endpoint must be a base URL without a query")
    return endpoint


def validate_token(raw: object) -> str:
    if not isinstance(raw, str):
        raise PolicyConfigError("FIRMSAFE_LEDGER_TOKEN is required for receipt sync")
    token = raw.strip()
    if not token:
        raise PolicyConfigError("FIRMSAFE_LEDGER_TOKEN is required for receipt sync")
    if len(token) > MAX_TOKEN_CHARS or not all(33 <= ord(char) < 127 for char in token):
        raise PolicyConfigError("FIRMSAFE_LEDGER_TOKEN contains invalid characters")
    return token


def read_ledger_token(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    return validate_token(env.get("FIRMSAFE_LEDGER_TOKEN") or "")


def ledger_endpoint_from_env(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    value = env.get("FIRMSAFE_LEDGER_URL") or ""
    return value if isinstance(value, str) else ""


class LedgerClient:
    """Push one verified receipt to a configured FirmSafe Ledger endpoint."""

    def __init__(
        self,
        endpoint: str,
        token: str | None = None,
        *,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.endpoint = normalize_endpoint(endpoint)
        if token is None:
            token = read_ledger_token(environ)
        else:
            token = validate_token(token)
        if (
            isinstance(timeout_sec, bool)
            or not isinstance(timeout_sec, (int, float))
            or not math.isfinite(timeout_sec)
            or timeout_sec <= 0
        ):
            raise PolicyConfigError("ledger timeout must be above 0")
        parsed = urllib.parse.urlsplit(self.endpoint)
        self._origin = (parsed.scheme, parsed.netloc)
        self._token = token
        self.timeout_sec = float(timeout_sec)
        self._opener = build_opener()

    def __repr__(self) -> str:
        return f"LedgerClient(endpoint={self.endpoint!r})"

    def push(self, payload: bytes, sha256_hex: str) -> None:
        """POST the exact export bytes with the receipt digest header only."""
        if not isinstance(payload, bytes):
            raise TypeError("receipt payload must be bytes")
        if not isinstance(sha256_hex, str) or not SHA256_PATTERN.fullmatch(sha256_hex):
            raise PolicyConfigError("receipt digest is invalid")
        headers = {
            "Content-Type": "application/json",
            "X-FirmSafe-SHA256": sha256_hex,
            "Authorization": f"Bearer {self._token}",
            "User-Agent": USER_AGENT,
        }
        request = urllib.request.Request(
            self.endpoint, data=payload, headers=headers, method="POST"
        )
        try:
            response = self._opener.open(request, timeout=self.timeout_sec)
        except urllib.error.HTTPError as error:
            error.close()
            raise ApiBudgetError(f"Ledger API returned HTTP {error.code}") from None
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as error:
            raise ApiBudgetError("Ledger API could not be reached") from None
        try:
            geturl = getattr(response, "geturl", None)
            if callable(geturl):
                landed = urllib.parse.urlsplit(str(geturl()))
                if (landed.scheme, landed.netloc) != self._origin:
                    raise ApiBudgetError("Ledger API redirected the request to another host")
            try:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
                raise ApiBudgetError("Ledger API could not be read") from None
            if isinstance(raw, bytes) and len(raw) > MAX_RESPONSE_BYTES:
                raise ApiBudgetError("Ledger API response was too large to read")
        finally:
            try:
                response.close()
            except Exception:
                pass


def push_verified_receipt(
    path: str | os.PathLike[str],
    endpoint: str,
    *,
    token: str | None = None,
    environ: Mapping[str, str] | None = None,
    keep_on_fail: bool = False,
) -> int:
    """Verify an export again, then push its exact bytes. Return an exit code."""
    from firmsafe.verify_export import (
        EXIT_CONFIG_ERROR,
        EXIT_OK,
        VerificationFailure,
        verify_file,
        verify_json_bytes,
    )

    code = verify_file(path, keep_on_fail=keep_on_fail)
    if code != EXIT_OK:
        return code
    try:
        data = Path(path).read_bytes()
    except OSError:
        print(
            "[FIRMSAFE-VERIFY-ERROR] export file could not be read",
            file=sys.stderr,
            flush=True,
        )
        return EXIT_CONFIG_ERROR
    try:
        digest = verify_json_bytes(data)
    except VerificationFailure:
        # The file changed after the first check: run the verifier again so
        # the failure is printed and removed with the same non-echoing rules.
        return verify_file(path, keep_on_fail=keep_on_fail)
    client = LedgerClient(endpoint, token, environ=environ)
    client.push(data, digest)
    return EXIT_OK
