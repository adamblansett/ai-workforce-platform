"""Timestamp-bound HMAC-SHA256 signing and constant-time verification."""

from __future__ import annotations

import hashlib
import hmac
import time

SIGNATURE_HEADER = "X-Workforce-Signature"
TIMESTAMP_HEADER = "X-Workforce-Timestamp"
SIGNATURE_PREFIX = "v1="
DEFAULT_REPLAY_WINDOW_SECONDS = 300


class SignatureError(ValueError):
    """Base error raised when an inter-agent event signature cannot be verified."""


class MissingSignatureError(SignatureError):
    """Raised when required signature or timestamp headers are absent or malformed."""


class ReplayWindowError(SignatureError):
    """Raised when the request timestamp falls outside the permitted replay window."""


class InvalidSignatureError(SignatureError):
    """Raised when the computed HMAC-SHA256 digest does not match the provided signature."""


def _compute_digest(raw_body: bytes, secret: str, timestamp: int) -> str:
    if not secret:
        raise ValueError("Signing secret must not be empty")
    signing_input = f"{timestamp}.".encode() + raw_body
    return hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()


def sign_payload(
    raw_body: bytes,
    secret: str,
    timestamp: int | None = None,
) -> tuple[str, str]:
    """Sign raw request bytes using timestamp-bound HMAC-SHA256 (`{timestamp}.{raw_body}`).

    Returns a `(timestamp_header_value, signature_header_value)` tuple.
    """
    ts = int(time.time()) if timestamp is None else int(timestamp)
    digest = _compute_digest(raw_body, secret, ts)
    return str(ts), f"{SIGNATURE_PREFIX}{digest}"


def build_signed_headers(
    raw_body: bytes,
    secret: str,
    timestamp: int | None = None,
) -> dict[str, str]:
    """Return HTTP headers containing the timestamp, signature, and JSON content type."""
    ts_header, sig_header = sign_payload(raw_body, secret, timestamp=timestamp)
    return {
        TIMESTAMP_HEADER: ts_header,
        SIGNATURE_HEADER: sig_header,
        "Content-Type": "application/json",
    }


def verify_signature(
    raw_body: bytes,
    secret: str,
    timestamp_header: str | None,
    signature_header: str | None,
    *,
    now: int | None = None,
    max_age_seconds: int = DEFAULT_REPLAY_WINDOW_SECONDS,
) -> int:
    """Verify timestamp-bound HMAC-SHA256 signature with replay-window protection.

    Uses constant-time comparison (`hmac.compare_digest`) to prevent timing attacks.
    Returns the verified UNIX timestamp in seconds.
    """
    if not timestamp_header or not signature_header:
        raise MissingSignatureError(
            f"Missing required headers: {TIMESTAMP_HEADER} and {SIGNATURE_HEADER}"
        )

    try:
        ts = int(timestamp_header.strip())
    except ValueError as exc:
        raise MissingSignatureError(
            f"Invalid integer value in {TIMESTAMP_HEADER}: {timestamp_header!r}"
        ) from exc

    current_ts = int(time.time()) if now is None else int(now)
    age = abs(current_ts - ts)
    if age > max_age_seconds:
        raise ReplayWindowError(
            f"Timestamp {ts} is outside the {max_age_seconds}s replay window "
            f"(drift={age}s)"
        )

    sig_value = signature_header.strip()
    if not sig_value.startswith(SIGNATURE_PREFIX):
        raise InvalidSignatureError(
            f"Signature header must start with {SIGNATURE_PREFIX!r}"
        )

    provided_digest = sig_value[len(SIGNATURE_PREFIX) :]
    expected_digest = _compute_digest(raw_body, secret, ts)
    if not hmac.compare_digest(provided_digest, expected_digest):
        raise InvalidSignatureError("HMAC-SHA256 signature mismatch")

    return ts
