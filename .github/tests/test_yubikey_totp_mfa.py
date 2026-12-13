"""Comprehensive unit tests for Layer 1 (Domain) & Layer 2 (Application)."""

from __future__ import annotations

import asyncio
import base64
from urllib.parse import parse_qs, urlsplit

import pytest

from custom_components.yubikey_totp_mfa.application.mfa_service import TotpMfaService
from custom_components.yubikey_totp_mfa.domain import (
    MfaDomainError,
    MfaLockoutError,
    MfaVerifierUnavailableError,
    TotpConfig,
    TotpCredential,
    build_otpauth_uri,
    generate_base32_secret,
    generate_totp_code,
    render_qr_data_uri,
    render_qr_svg,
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

    async def async_mark_used(self, token_id: str) -> None:
        if token_id in self.items:
            self.items[token_id].last_used_at = "used"

    async def async_remove(self, token_id: str, user_id: str | None = None) -> bool:
        tok = self.items.get(token_id)
        if tok is None or (user_id is not None and tok.user_id != user_id):
            return False
        del self.items[token_id]
        return True


class StubYubicoVerifier:
    """Deterministic YubiCloud adapter double for application tests."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str | None]] = []
        self.error: Exception | None = None
        self.result = True

    async def async_verify(
        self,
        value: str,
        expected_public_id: str | None = None,
    ) -> bool:
        self.calls.append((value, expected_public_id))
        if self.error is not None:
            raise self.error
        return self.result


def test_rfc6238_known_test_vector() -> None:
    """Verify RFC 6238 Appendix B SHA1 test vector (94287082 at T=59)."""
    # ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    code, step = generate_totp_code(
        secret, timestamp=59, period=30, digits=8, algorithm="SHA1"
    )
    assert step == 1
    assert code == "94287082"


def test_replay_protection_and_clock_skew() -> None:
    secret = "JBSWY3DPEHPK3PXP"
    code_t10, _ = generate_totp_code(secret, timestamp=300, period=30, digits=6)

    # First verification succeeds at timestamp=305 (same step 10)
    step = verify_totp_code(
        secret, code_t10, timestamp=305, skew_windows=1, last_verified_step=-1
    )
    assert step == 10

    # Immediate replay within same window must fail
    replay = verify_totp_code(
        secret, code_t10, timestamp=310, skew_windows=1, last_verified_step=10
    )
    assert replay is None

    # Next window code succeeds
    code_t11, _ = generate_totp_code(secret, timestamp=330, period=30, digits=6)
    next_step = verify_totp_code(
        secret, code_t11, timestamp=332, skew_windows=1, last_verified_step=10
    )
    assert next_step == 11


def test_otpauth_uri_and_qr_svg_generation() -> None:
    uri = build_otpauth_uri(
        "JBSWY3DPEHPK3PXP", account_name="seb5594", issuer="Home Assistant"
    )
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
    assert (
        await svc.verify_user_code("user-1", valid_code, now_unix=1_700_000_005)
        is False
    )

    # Next window code succeeds
    next_code, _ = generate_totp_code(pending.secret_b32, timestamp=1_700_000_030)
    assert (
        await svc.verify_user_code("user-1", next_code, now_unix=1_700_000_030) is True
    )

    # Trigger lockout after 3 invalid attempts
    for _ in range(3):
        await svc.verify_user_code("user-1", "000000", now_unix=1_700_000_060)

    with pytest.raises(MfaLockoutError):
        await svc.verify_user_code("user-1", "111111", now_unix=1_700_000_061)

    svc.reset_lockout("user-1")
    code_after_reset, _ = generate_totp_code(
        pending.secret_b32, timestamp=1_700_000_090
    )
    assert (
        await svc.verify_user_code("user-1", code_after_reset, now_unix=1_700_000_090)
        is True
    )


def test_rfc6238_sha256_and_sha512_vectors() -> None:
    vectors = (
        (b"12345678901234567890123456789012", "SHA256", "46119246"),
        (
            b"1234567890123456789012345678901234567890123456789012345678901234",
            "SHA512",
            "90693936",
        ),
    )
    for raw_secret, algorithm, expected in vectors:
        secret = base64.b32encode(raw_secret).decode("ascii").rstrip("=")
        code, step = generate_totp_code(
            secret, timestamp=59, digits=8, algorithm=algorithm
        )
        assert step == 1
        assert code == expected


def test_secret_generation_has_160_bits_and_no_padding() -> None:
    secret = generate_base32_secret()
    assert len(base64.b32decode(secret + "=" * ((8 - len(secret) % 8) % 8))) == 20
    assert secret == secret.upper()
    assert "=" not in secret


@pytest.mark.parametrize(
    ("timestamp", "period"),
    [(-1, 30), (30, 0), (30, -1)],
)
def test_generation_rejects_invalid_time_parameters(
    timestamp: int, period: int
) -> None:
    with pytest.raises(MfaDomainError):
        generate_totp_code("JBSWY3DPEHPK3PXP", timestamp, period=period)


@pytest.mark.parametrize("code", ["１２３４５６", "12x456", "12345", "1234567"])
def test_verification_rejects_malformed_codes(code: str) -> None:
    assert verify_totp_code("JBSWY3DPEHPK3PXP", code, timestamp=1_700_000_000) is None


def test_otpauth_uri_encodes_label_and_issuer() -> None:
    uri = build_otpauth_uri(
        "JBSWY3DPEHPK3PXP",
        account_name="Seb/astian + 1",
        issuer="My / Home Assistant",
    )
    parsed = urlsplit(uri)
    assert "%2F" in parsed.path
    assert parse_qs(parsed.query)["issuer"] == ["My / Home Assistant"]


def test_qr_data_uri_contains_the_same_svg_as_the_renderer() -> None:
    uri = build_otpauth_uri(
        "JBSWY3DPEHPK3PXP", account_name="seb5594", issuer="Home Assistant"
    )
    data_uri = render_qr_data_uri(uri)
    prefix = "data:image/svg+xml;base64,"
    assert data_uri.startswith(prefix)
    encoded_svg = data_uri[len(prefix) :]
    svg = base64.b64decode(encoded_svg).decode("utf-8")
    assert svg == render_qr_svg(uri)
    assert svg.startswith('<svg xmlns="http://www.w3.org/2000/svg"')


async def _enroll(
    service: TotpMfaService,
    user_id: str,
    timestamp: int = 1_700_000_000,
    label: str = "Test YubiKey",
) -> TotpCredential:
    pending = service.begin_enrollment(user_id, user_id)
    code, _ = generate_totp_code(pending.secret_b32, timestamp=timestamp)
    return await service.complete_enrollment(
        pending.enrollment_id,
        user_id,
        code,
        label=label,
        now_unix=timestamp,
    )


@pytest.mark.asyncio
async def test_invalid_enrollment_code_does_not_consume_or_store_secret() -> None:
    repo = InMemoryTotpRepo()
    service = TotpMfaService(repo, TotpConfig())
    pending = service.begin_enrollment("user-1", "sebastian")

    with pytest.raises(MfaDomainError):
        await service.complete_enrollment(
            pending.enrollment_id,
            "user-1",
            "xxxxxx",
            now_unix=1_700_000_000,
        )
    assert repo.list_for_user("user-1") == []

    valid_code, _ = generate_totp_code(pending.secret_b32, timestamp=1_700_000_000)
    credential = await service.complete_enrollment(
        pending.enrollment_id,
        "user-1",
        valid_code,
        now_unix=1_700_000_000,
    )
    assert credential.token_id in repo.items


@pytest.mark.asyncio
async def test_enrollment_is_user_scoped_and_respects_single_key_policy() -> None:
    repo = InMemoryTotpRepo()
    service = TotpMfaService(repo, TotpConfig(allow_multiple_tokens=False))
    pending = service.begin_enrollment("user-1", "sebastian")
    valid_code, _ = generate_totp_code(pending.secret_b32, timestamp=1_700_000_000)
    with pytest.raises(MfaDomainError):
        await service.complete_enrollment(
            pending.enrollment_id,
            "user-2",
            valid_code,
            now_unix=1_700_000_000,
        )

    await service.complete_enrollment(
        pending.enrollment_id,
        "user-1",
        valid_code,
        now_unix=1_700_000_000,
    )
    with pytest.raises(MfaDomainError):
        service.begin_enrollment("user-1", "sebastian")


@pytest.mark.asyncio
async def test_token_revocation_checks_user_and_public_data_hides_secret() -> None:
    repo = InMemoryTotpRepo()
    service = TotpMfaService(repo, TotpConfig())
    credential = await _enroll(service, "user-1")

    assert "secret_b32" not in credential.to_public_dict()
    assert await service.revoke_token(credential.token_id, user_id="user-2") is False
    assert service.has_enrolled_tokens("user-1")
    assert await service.revoke_token(credential.token_id, user_id="user-1") is True
    assert not service.has_enrolled_tokens("user-1")


@pytest.mark.asyncio
async def test_expired_enrollment_is_removed() -> None:
    clock = [100.0]
    service = TotpMfaService(
        InMemoryTotpRepo(), TotpConfig(), monotonic=lambda: clock[0]
    )
    pending = service.begin_enrollment("user-1", "sebastian")
    clock[0] += 601

    with pytest.raises(MfaDomainError):
        await service.complete_enrollment(
            pending.enrollment_id,
            "user-1",
            "123456",
            now_unix=1_700_000_000,
        )


@pytest.mark.asyncio
async def test_lockout_backoff_is_exponential_and_bounded() -> None:
    clock = [100.0]
    service = TotpMfaService(
        InMemoryTotpRepo(),
        TotpConfig(max_attempts=1, lockout_seconds=1800),
        monotonic=lambda: clock[0],
    )
    await _enroll(service, "user-1")

    assert await service.verify_user_code("user-1", "xxxxxx") is False
    with pytest.raises(MfaLockoutError, match="1800 seconds"):
        await service.verify_user_code("user-1", "xxxxxx")

    clock[0] += 1801
    assert await service.verify_user_code("user-1", "xxxxxx") is False
    with pytest.raises(MfaLockoutError, match="3600 seconds"):
        await service.verify_user_code("user-1", "xxxxxx")

    clock[0] += 3601
    assert await service.verify_user_code("user-1", "xxxxxx") is False
    with pytest.raises(MfaLockoutError, match="3600 seconds"):
        await service.verify_user_code("user-1", "xxxxxx")


@pytest.mark.asyncio
async def test_concurrent_verification_cannot_replay_a_code() -> None:
    class DelayedRepo(InMemoryTotpRepo):
        async def async_mark_verified(self, token_id: str, verified_step: int) -> None:
            await asyncio.sleep(0)
            await super().async_mark_verified(token_id, verified_step)

    repo = DelayedRepo()
    service = TotpMfaService(repo, TotpConfig())
    credential = await _enroll(service, "user-1")
    timestamp = 1_700_000_030
    code, _ = generate_totp_code(credential.secret_b32, timestamp=timestamp)

    results = await asyncio.gather(
        service.verify_user_code("user-1", code, now_unix=timestamp),
        service.verify_user_code("user-1", code, now_unix=timestamp),
    )
    assert sorted(results) == [False, True]


@pytest.mark.asyncio
async def test_44_character_yubico_otp_enrollment_and_login() -> None:
    repo = InMemoryTotpRepo()
    verifier = StubYubicoVerifier()
    service = TotpMfaService(repo, TotpConfig(), yubico_verifier=verifier)
    pending = service.begin_enrollment("user-1", "sebastian")
    yubico_otp = "C" * 44

    credential = await service.complete_enrollment(
        pending.enrollment_id,
        "user-1",
        yubico_otp,
        label="Legacy YubiKey",
    )

    assert credential.credential_type == "yubico_otp"
    assert credential.secret_b32 is None
    assert credential.public_id == "c" * 12
    assert "secret_b32" not in credential.to_public_dict()
    assert verifier.calls == [("c" * 44, None)]
    assert await service.verify_user_code("user-1", "c" * 44) is True
    assert verifier.calls[-1] == ("c" * 44, "c" * 12)
    assert repo.items[credential.token_id].last_used_at == "used"

    # The key's public ID binds the credential to this YubiKey and HA user.
    call_count = len(verifier.calls)
    assert await service.verify_user_code("user-2", "c" * 44) is False
    assert await service.verify_user_code("user-1", "d" * 44) is False
    assert len(verifier.calls) == call_count


@pytest.mark.asyncio
async def test_yubico_otp_public_id_cannot_be_enrolled_twice() -> None:
    repo = InMemoryTotpRepo()
    service = TotpMfaService(repo, TotpConfig(), yubico_verifier=StubYubicoVerifier())
    first = service.begin_enrollment("user-1", "one")
    await service.complete_enrollment(first.enrollment_id, "user-1", "c" * 44)

    second = service.begin_enrollment("user-2", "two")
    with pytest.raises(MfaDomainError, match="already enrolled"):
        await service.complete_enrollment(second.enrollment_id, "user-2", "c" * 44)
    assert len(repo.list_all()) == 1


@pytest.mark.asyncio
async def test_yubicloud_outage_does_not_count_as_a_bad_login_attempt() -> None:
    repo = InMemoryTotpRepo()
    verifier = StubYubicoVerifier()
    service = TotpMfaService(
        repo,
        TotpConfig(max_attempts=1),
        yubico_verifier=verifier,
    )
    pending = service.begin_enrollment("user-1", "sebastian")
    credential = await service.complete_enrollment(
        pending.enrollment_id, "user-1", "c" * 44
    )

    verifier.error = MfaVerifierUnavailableError("offline")
    with pytest.raises(MfaVerifierUnavailableError):
        await service.verify_user_code("user-1", "c" * 44)

    verifier.error = None
    assert await service.verify_user_code("user-1", "c" * 44) is True
    assert credential.token_id in repo.items


@pytest.mark.asyncio
async def test_yubico_otp_cannot_be_enrolled_without_yubicloud_configuration() -> None:
    repo = InMemoryTotpRepo()
    service = TotpMfaService(repo, TotpConfig())
    pending = service.begin_enrollment("user-1", "sebastian")

    with pytest.raises(MfaVerifierUnavailableError):
        await service.complete_enrollment(pending.enrollment_id, "user-1", "c" * 44)
    assert repo.list_for_user("user-1") == []
