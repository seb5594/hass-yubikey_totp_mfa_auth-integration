"""Pure helpers for the touch-triggered Yubico OTP format."""

from __future__ import annotations

YUBICO_OTP_LENGTH = 44
_MODHEX_ALPHABET = frozenset("cbdefghijklnrtuv")


def normalize_yubico_otp(value: str) -> str | None:
    """Normalize a 44-character ModHex OTP, returning None for every other input."""
    code = "".join(value.strip().split()).lower()
    if len(code) != YUBICO_OTP_LENGTH or any(
        char not in _MODHEX_ALPHABET for char in code
    ):
        return None
    return code


def yubico_public_id(value: str) -> str | None:
    """Return the public identifier embedded in a well-formed Yubico OTP."""
    code = normalize_yubico_otp(value)
    return code[:12] if code is not None else None
