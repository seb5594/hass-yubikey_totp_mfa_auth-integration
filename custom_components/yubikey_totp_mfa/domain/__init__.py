"""Layer 1: Pure-Python Domain models, RFC 6238 TOTP crypto & QR SVG generator."""

from .models import (
    MfaCredentialAlreadyEnrolledError,
    MfaDomainError,
    MfaLockoutError,
    MfaReplayError,
    MfaVerifierUnavailableError,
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
from .yubico_otp import normalize_yubico_otp, yubico_public_id

__all__ = [
    "MfaCredentialAlreadyEnrolledError",
    "MfaDomainError",
    "MfaLockoutError",
    "MfaReplayError",
    "MfaVerifierUnavailableError",
    "PendingEnrollment",
    "TotpConfig",
    "TotpCredential",
    "build_otpauth_uri",
    "generate_base32_secret",
    "generate_totp_code",
    "normalize_yubico_otp",
    "render_qr_data_uri",
    "render_qr_svg",
    "verify_totp_code",
    "yubico_public_id",
]
