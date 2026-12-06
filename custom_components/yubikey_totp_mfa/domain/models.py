"""Domain entities and exceptions for YubiKey OATH-TOTP MFA."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


class MfaDomainError(Exception):
    """Base domain error for YubiKey TOTP MFA."""


class MfaReplayError(MfaDomainError):
    """Raised when a TOTP code from an already-used time step is replayed."""


class MfaLockoutError(MfaDomainError):
    """Raised when a user is temporarily locked out due to failed attempts."""


class MfaCredentialAlreadyEnrolledError(MfaDomainError):
    """Raised when a YubiKey credential is already linked to a Home Assistant user."""


class MfaVerifierUnavailableError(MfaDomainError):
    """Raised when the configured remote OTP verifier cannot be trusted or reached."""


@dataclass(frozen=True)
class TotpConfig:
    """Immutable TOTP policy settings."""

    issuer: str = "Home Assistant"
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"
    skew_windows: int = 1
    allow_multiple_tokens: bool = True
    max_attempts: int = 5
    lockout_seconds: int = 300


@dataclass
class TotpCredential:
    """Represents an enrolled YubiKey OTP credential bound to a Home Assistant user."""

    token_id: str
    user_id: str
    label: str
    secret_b32: str | None
    digits: int = 6
    period: int = 30
    algorithm: str = "SHA1"
    last_verified_step: int = -1
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    last_used_at: str | None = None
    credential_type: str = "totp"
    public_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "user_id": self.user_id,
            "label": self.label,
            "secret_b32": self.secret_b32,
            "credential_type": self.credential_type,
            "public_id": self.public_id,
            "digits": self.digits,
            "period": self.period,
            "algorithm": self.algorithm,
            "last_verified_step": self.last_verified_step,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
        }

    def to_public_dict(self) -> dict[str, Any]:
        """Return safe metadata without leaking the Base32 shared secret."""
        metadata = {
            "token_id": self.token_id,
            "user_id": self.user_id,
            "label": self.label,
            "credential_type": self.credential_type,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
        }
        if self.credential_type == "totp":
            metadata.update(
                digits=self.digits,
                period=self.period,
                algorithm=self.algorithm,
            )
        return metadata

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TotpCredential:
        return cls(
            token_id=str(data["token_id"]),
            user_id=str(data["user_id"]),
            label=str(data.get("label", "YubiKey TOTP")),
            secret_b32=(
                str(data["secret_b32"]) if data.get("secret_b32") is not None else None
            ),
            digits=int(data.get("digits", 6)),
            period=int(data.get("period", 30)),
            algorithm=str(data.get("algorithm", "SHA1")),
            last_verified_step=int(data.get("last_verified_step", -1)),
            created_at=str(
                data.get("created_at", datetime.now(timezone.utc).isoformat())
            ),
            last_used_at=data.get("last_used_at"),
            credential_type=str(data.get("credential_type", "totp")),
            public_id=(str(data["public_id"]) if data.get("public_id") else None),
        )


@dataclass(frozen=True)
class PendingEnrollment:
    """Temporary unconfirmed YubiKey enrollment awaiting first valid TOTP code."""

    enrollment_id: str
    user_id: str
    username: str
    secret_b32: str
    otpauth_uri: str
    qr_svg_data_uri: str
    digits: int
    period: int
    algorithm: str
    expires_at_monotonic: float
