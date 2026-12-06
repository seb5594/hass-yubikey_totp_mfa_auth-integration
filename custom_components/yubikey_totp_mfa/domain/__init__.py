"""Layer 1: Pure-Python Domain models, RFC 6238 TOTP crypto & QR SVG generator."""

from .models import (
    MfaDomainError,
    MfaLockoutError,
    MfaReplayError,
    PendingEnrollment,
    TotpConfig,
    TotpCredential,
)
from .qr_svg import render_qr_data_uri, render_qr_svg
from .totp_engine import (
    build_otpauth_uri,
    generate_base32_secret,
    generate_totp_code,
    verify_totp_code,
)

__all__ = [
    "MfaDomainError",
    "MfaLockoutError",
    "MfaReplayError",
    "PendingEnrollment",
    "TotpConfig",
    "TotpCredential",
    "build_otpauth_uri",
    "generate_base32_secret",
    "generate_totp_code",
    "render_qr_data_uri",
    "render_qr_svg",
    "verify_totp_code",
]
