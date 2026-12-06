"""RFC 6238 / RFC 4226 pure-Python TOTP cryptographic engine."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from urllib.parse import quote

from .models import MfaDomainError

_SUPPORTED_ALGOS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def generate_base32_secret(num_bytes: int = 20) -> str:
    """Generate a cryptographically random Base32 secret (160-bit default per RFC 4226)."""
    raw = secrets.token_bytes(num_bytes)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def decode_base32_secret(secret_b32: str) -> bytes:
    """Normalize and decode a Base32 secret string."""
    cleaned = "".join(secret_b32.strip().upper().split())
    if not cleaned:
        raise MfaDomainError("Empty TOTP secret.")
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        return base64.b32decode(cleaned + padding, casefold=True)
    except Exception as err:
        raise MfaDomainError("Invalid Base32 TOTP secret.") from err


def generate_totp_code(
    secret_b32: str,
    timestamp: float,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
) -> tuple[str, int]:
    """Compute RFC 6238 TOTP code and time-step counter for a given Unix timestamp."""
    algo_upper = algorithm.upper()
    digest_fn = _SUPPORTED_ALGOS.get(algo_upper)
    if digest_fn is None:
        raise MfaDomainError(f"Unsupported TOTP algorithm: {algorithm}")

    if digits not in (6, 7, 8):
        raise MfaDomainError(f"Unsupported TOTP digit count: {digits}")
    if period <= 0:
        raise MfaDomainError("TOTP period must be a positive number of seconds.")
    if timestamp < 0:
        raise MfaDomainError("TOTP timestamp cannot be negative.")

    key = decode_base32_secret(secret_b32)
    step = int(timestamp // period)
    counter_bytes = struct.pack(">Q", step)
    mac = hmac.new(key, counter_bytes, digest_fn).digest()

    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    otp_int = binary % (10**digits)
    return f"{otp_int:0{digits}d}", step


def verify_totp_code(
    secret_b32: str,
    code: str,
    timestamp: float,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "SHA1",
    skew_windows: int = 1,
    last_verified_step: int = -1,
) -> int | None:
    """Verify user-supplied TOTP code across ±skew_windows using constant-time comparison.

    Returns the matched time_step on success, or None if invalid or replayed.
    """
    normalized = code.strip()
    if not normalized.isascii() or not normalized.isdigit() or len(normalized) != digits:
        return None

    matched_step: int | None = None
    for delta in range(-abs(skew_windows), abs(skew_windows) + 1):
        candidate_ts = timestamp + (delta * period)
        if candidate_ts < 0:
            continue
        expected_code, step = generate_totp_code(
            secret_b32=secret_b32,
            timestamp=candidate_ts,
            period=period,
            digits=digits,
            algorithm=algorithm,
        )
        if hmac.compare_digest(normalized, expected_code):
            if step <= last_verified_step:
                # Replay attempt within or behind an already-accepted time window
                return None
            matched_step = step

    return matched_step


def build_otpauth_uri(
    secret_b32: str,
    account_name: str,
    issuer: str = "Home Assistant",
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> str:
    """Build standard Key URI Format (`otpauth://totp/...`) compatible with Yubico Authenticator."""
    safe_issuer = issuer.replace(":", " ").strip() or "Home Assistant"
    safe_account = account_name.replace(":", "_").strip() or "user"
    label = f"{quote(safe_issuer, safe='')}:{quote(safe_account, safe='')}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret_b32}"
        f"&issuer={quote(safe_issuer, safe='')}"
        f"&algorithm={algorithm.upper()}"
        f"&digits={digits}"
        f"&period={period}"
    )
