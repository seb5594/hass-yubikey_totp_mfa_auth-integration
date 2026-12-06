"""Application use-cases for YubiKey OATH-TOTP enrollment & verification."""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import Callable
from math import ceil
from typing import Protocol

from ..domain import (
    MfaCredentialAlreadyEnrolledError,
    MfaDomainError,
    MfaLockoutError,
    MfaVerifierUnavailableError,
    PendingEnrollment,
    TotpConfig,
    TotpCredential,
    build_otpauth_uri,
    generate_base32_secret,
    normalize_yubico_otp,
    render_qr_data_uri,
    verify_totp_code,
    yubico_public_id,
)

_MAX_LOCKOUT_SECONDS = 3600


class CredentialStoreProtocol(Protocol):
    """Port implemented by the Layer 3 persistence repository."""

    def list_for_user(self, user_id: str) -> list[TotpCredential]: ...
    def list_all(self) -> list[TotpCredential]: ...
    async def async_add(self, credential: TotpCredential) -> None: ...
    async def async_mark_verified(self, token_id: str, verified_step: int) -> None: ...
    async def async_mark_used(self, token_id: str) -> None: ...
    async def async_remove(self, token_id: str, user_id: str | None = None) -> bool: ...


class YubicoOtpVerifierProtocol(Protocol):
    """Port implemented by the infrastructure YubiCloud adapter."""

    async def async_verify(
        self,
        value: str,
        expected_public_id: str | None = None,
    ) -> bool: ...


class TotpMfaService:
    """Coordinate enrollment, verification, replay protection & rate limiting."""

    def __init__(
        self,
        repository: CredentialStoreProtocol,
        config: TotpConfig,
        yubico_verifier: YubicoOtpVerifierProtocol | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._repo = repository
        self.config = config
        self._yubico_verifier = yubico_verifier
        self._monotonic = monotonic
        self._pending: dict[str, PendingEnrollment] = {}
        self._failed_attempts: dict[str, int] = {}
        self._locked_until: dict[str, float] = {}
        self._lockout_count: dict[str, int] = {}
        self._user_locks: dict[str, asyncio.Lock] = {}

    def update_config(self, config: TotpConfig) -> None:
        self.config = config

    def has_enrolled_tokens(self, user_id: str) -> bool:
        return len(self._repo.list_for_user(user_id)) > 0

    def list_user_tokens(self, user_id: str) -> list[TotpCredential]:
        return self._repo.list_for_user(user_id)

    def list_all_tokens(self) -> list[TotpCredential]:
        return self._repo.list_all()

    def begin_enrollment(self, user_id: str, username: str) -> PendingEnrollment:
        """Create a new pending YubiKey TOTP secret + QR code for user setup."""
        self._purge_expired_enrollments()
        existing = self._repo.list_for_user(user_id)
        if existing and not self.config.allow_multiple_tokens:
            raise MfaDomainError(
                "Multiple YubiKey TOTP tokens per user are disabled by administrator policy."
            )

        secret = generate_base32_secret(num_bytes=20)
        uri = build_otpauth_uri(
            secret_b32=secret,
            account_name=username,
            issuer=self.config.issuer,
            digits=self.config.digits,
            period=self.config.period,
            algorithm=self.config.algorithm,
        )
        enrollment = PendingEnrollment(
            enrollment_id=secrets.token_urlsafe(16),
            user_id=user_id,
            username=username,
            secret_b32=secret,
            otpauth_uri=uri,
            qr_svg_data_uri=render_qr_data_uri(uri),
            digits=self.config.digits,
            period=self.config.period,
            algorithm=self.config.algorithm,
            expires_at_monotonic=self._monotonic() + 600.0,
        )
        self._pending[enrollment.enrollment_id] = enrollment
        return enrollment

    async def complete_enrollment(
        self,
        enrollment_id: str,
        user_id: str,
        code: str,
        label: str = "YubiKey 5 NFC",
        now_unix: float | None = None,
    ) -> TotpCredential:
        """Confirm pending enrollment by validating the first code from the YubiKey."""
        self._purge_expired_enrollments()
        pending = self._pending.get(enrollment_id)
        if pending is None or pending.user_id != user_id:
            raise MfaDomainError("Enrollment session expired or invalid.")
        if not self.config.allow_multiple_tokens and self._repo.list_for_user(user_id):
            self._pending.pop(enrollment_id, None)
            raise MfaDomainError("Multiple YubiKey TOTP tokens per user are disabled.")

        yubico_otp = normalize_yubico_otp(code)
        if yubico_otp is not None:
            public_id = yubico_public_id(yubico_otp)
            if any(
                token.credential_type == "yubico_otp" and token.public_id == public_id
                for token in self._repo.list_all()
            ):
                raise MfaCredentialAlreadyEnrolledError(
                    "This Yubico OTP key is already enrolled."
                )
            if self._yubico_verifier is None:
                raise MfaVerifierUnavailableError(
                    "Yubico OTP validation is not configured."
                )
            if not await self._yubico_verifier.async_verify(yubico_otp):
                raise MfaDomainError("Invalid verification code from YubiKey.")

            self._pending.pop(enrollment_id, None)
            credential = TotpCredential(
                token_id=secrets.token_urlsafe(12),
                user_id=user_id,
                label=label.strip() or "YubiKey",
                secret_b32=None,
                credential_type="yubico_otp",
                public_id=public_id,
            )
            await self._repo.async_add(credential)
            return credential

        ts = time.time() if now_unix is None else now_unix
        matched_step = verify_totp_code(
            secret_b32=pending.secret_b32,
            code=code,
            timestamp=ts,
            period=pending.period,
            digits=pending.digits,
            algorithm=pending.algorithm,
            skew_windows=self.config.skew_windows,
            last_verified_step=-1,
        )
        if matched_step is None:
            raise MfaDomainError("Invalid verification code from YubiKey.")

        self._pending.pop(enrollment_id, None)
        credential = TotpCredential(
            token_id=secrets.token_urlsafe(12),
            user_id=user_id,
            label=label.strip() or "YubiKey 5 NFC",
            secret_b32=pending.secret_b32,
            digits=pending.digits,
            period=pending.period,
            algorithm=pending.algorithm,
            last_verified_step=matched_step,
            credential_type="totp",
        )
        await self._repo.async_add(credential)
        return credential

    async def verify_user_code(
        self,
        user_id: str,
        code: str,
        now_unix: float | None = None,
    ) -> bool:
        """Verify either a TOTP or Yubico OTP code against the user's enrolled keys."""
        async with self._lock_for_user(user_id):
            return await self._verify_user_code_locked(user_id, code, now_unix)

    async def _verify_user_code_locked(
        self,
        user_id: str,
        code: str,
        now_unix: float | None,
    ) -> bool:
        """Verify a code while holding the per-user replay and rate-limit lock."""
        now_mono = self._monotonic()
        locked_until = self._locked_until.get(user_id, 0.0)
        if now_mono < locked_until:
            remaining = ceil(locked_until - now_mono)
            raise MfaLockoutError(
                f"Too many failed MFA attempts. Try again in {remaining} seconds."
            )

        tokens = self._repo.list_for_user(user_id)
        if not tokens:
            return False

        yubico_otp = normalize_yubico_otp(code)
        if yubico_otp is not None:
            for token in tokens:
                if (
                    token.credential_type != "yubico_otp"
                    or token.public_id is None
                    or token.public_id != yubico_public_id(yubico_otp)
                ):
                    continue
                if self._yubico_verifier is None:
                    raise MfaVerifierUnavailableError(
                        "Yubico OTP validation is not configured."
                    )
                if await self._yubico_verifier.async_verify(
                    yubico_otp,
                    expected_public_id=token.public_id,
                ):
                    self._clear_user_failures(user_id)
                    await self._repo.async_mark_used(token.token_id)
                    return True
                break
            return self._record_failure(user_id)

        ts = time.time() if now_unix is None else now_unix
        for token in tokens:
            if token.credential_type != "totp" or token.secret_b32 is None:
                continue
            matched_step = verify_totp_code(
                secret_b32=token.secret_b32,
                code=code,
                timestamp=ts,
                period=token.period,
                digits=token.digits,
                algorithm=token.algorithm,
                skew_windows=self.config.skew_windows,
                last_verified_step=token.last_verified_step,
            )
            if matched_step is not None:
                self._clear_user_failures(user_id)
                await self._repo.async_mark_verified(token.token_id, matched_step)
                return True

        return self._record_failure(user_id)

    def _record_failure(self, user_id: str) -> bool:
        """Count a wrong submitted code and apply the existing bounded lockout policy."""
        now_mono = self._monotonic()
        failures = self._failed_attempts.get(user_id, 0) + 1
        self._failed_attempts[user_id] = failures
        if failures >= self.config.max_attempts:
            lockout_count = self._lockout_count.get(user_id, 0) + 1
            self._lockout_count[user_id] = lockout_count
            multiplier = 2 ** min(lockout_count - 1, 10)
            lockout_seconds = min(
                self.config.lockout_seconds * multiplier,
                _MAX_LOCKOUT_SECONDS,
            )
            self._locked_until[user_id] = now_mono + lockout_seconds
            self._failed_attempts[user_id] = 0
        return False

    def _clear_user_failures(self, user_id: str) -> None:
        self._failed_attempts.pop(user_id, None)
        self._locked_until.pop(user_id, None)
        self._lockout_count.pop(user_id, None)

    async def revoke_token(self, token_id: str, user_id: str | None = None) -> bool:
        return await self._repo.async_remove(token_id, user_id=user_id)

    def reset_lockout(self, user_id: str) -> None:
        self._failed_attempts.pop(user_id, None)
        self._locked_until.pop(user_id, None)
        self._lockout_count.pop(user_id, None)

    def _purge_expired_enrollments(self) -> None:
        now = self._monotonic()
        expired = [k for k, v in self._pending.items() if now > v.expires_at_monotonic]
        for k in expired:
            self._pending.pop(k, None)

    def _lock_for_user(self, user_id: str) -> asyncio.Lock:
        """Return a per-user lock so concurrent validations cannot accept one code twice."""
        lock = self._user_locks.get(user_id)
        if lock is None:
            lock = self._user_locks[user_id] = asyncio.Lock()
        return lock
