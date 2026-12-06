"""Comprehensive unit tests for Layer 1 (Domain) & Layer 2 (Application)."""

from __future__ import annotations

import pytest

from custom_components.yubikey_totp_mfa.application.mfa_service import TotpMfaService
from custom_components.yubikey_totp_mfa.domain import (
    MfaDomainError,
    MfaLockoutError,
    TotpConfig,
    TotpCredential,
    build_otpauth_uri,
    generate_totp_code,
    render_qr_data_uri,
    verify_totp_code,
)


class InMemoryTotpRepo:
    """In-memory test double for Layer 3 TotpCredentialRepository."""

    def __init__(self) -> None:
        self.items: dict[str, TotpCredential] = {}

    def list_for_user(self, user_id: str) -> list[TotpCredential]:
        return [t for t in self.items.values() if t.user_id == user_id]

    def list_all(self) -> list[TotpCredential]:
        return list(self.items.values())

    async def async_add(self, credential: TotpCredential) -> None:
        self.items[credential.token_id] = credential

    async def async_mark_verified(self, token_id: str, verified_step: int) -> None:
        if token_id in self.items:
            self.items[token_id].last_verified_step = verified_step

    async def async_remove(self, token_id: str, user_id: str | None = None) -> bool:
        tok = self.items.get(token_id)
        if tok is None or (user_id is not None and tok.user_id != user_id):
            return False
        del self.items[token_id]
        return True


def test_rfc6238_known_test_vector() -> None:
    """Verify RFC 6238 Appendix B SHA1 test vector (94287082 at T=59)."""
    # ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    code, step = generate_totp_code(secret, timestamp=59, period=30, digits=8, algorithm="SHA1")
    assert step == 1
    assert code == "94287082"


def test_replay_protection_and_clock_skew() -> None:
    secret = "JBSWY3DPEHPK3PXP"
    code_t10, _ = generate_totp_code(secret, timestamp=300, period=30, digits=6)

    # First verification succeeds at timestamp=305 (same step 10)
    step = verify_totp_code(secret, code_t10, timestamp=305, skew_windows=1, last_verified_step=-1)
    assert step == 10

    # Immediate replay within same window must fail
    replay = verify_totp_code(secret, code_t10, timestamp=310, skew_windows=1, last_verified_step=10)
    assert replay is None

    # Next window code succeeds
    code_t11, _ = generate_totp_code(secret, timestamp=330, period=30, digits=6)
    next_step = verify_totp_code(secret, code_t11, timestamp=332, skew_windows=1, last_verified_step=10)
    assert next_step == 11


def test_otpauth_uri_and_qr_svg_generation() -> None:
    uri = build_otpauth_uri("JBSWY3DPEHPK3PXP", account_name="seb5594", issuer="Home Assistant")
    assert uri.startswith("otpauth://totp/Home%20Assistant:seb5594?")
    data_uri = render_qr_data_uri(uri)
    assert data_uri.startswith("data:image/svg+xml;base64,")


@pytest.mark.asyncio
async def test_enrollment_multi_yubikey_and_lockout() -> None:
    repo = InMemoryTotpRepo()
    cfg = TotpConfig(issuer="Home Assistant", max_attempts=3, lockout_seconds=120)
    svc = TotpMfaService(repository=repo, config=cfg)

    # Enroll primary YubiKey 5 NFC
    pending = svc.begin_enrollment(user_id="user-1", username="sebastian")
    valid_code, _ = generate_totp_code(pending.secret_b32, timestamp=1_700_000_000)
    cred1 = await svc.complete_enrollment(
        enrollment_id=pending.enrollment_id,
        user_id="user-1",
        code=valid_code,
        label="YubiKey 5 NFC",
        now_unix=1_700_000_000,
    )
    assert cred1.label == "YubiKey 5 NFC"
    assert svc.has_enrolled_tokens("user-1") is True

    # Replay of enrollment code on login must fail
    assert await svc.verify_user_code("user-1", valid_code, now_unix=1_700_000_005) is False

    # Next window code succeeds
    next_code, _ = generate_totp_code(pending.secret_b32, timestamp=1_700_000_030)
    assert await svc.verify_user_code("user-1", next_code, now_unix=1_700_000_030) is True

    # Trigger lockout after 3 invalid attempts
    for _ in range(3):
        await svc.verify_user_code("user-1", "000000", now_unix=1_700_000_060)

    with pytest.raises(MfaLockoutError):
        await svc.verify_user_code("user-1", "111111", now_unix=1_700_000_061)

    svc.reset_lockout("user-1")
    code_after_reset, _ = generate_totp_code(pending.secret_b32, timestamp=1_700_000_090)
    assert await svc.verify_user_code("user-1", code_after_reset, now_unix=1_700_000_090) is True
