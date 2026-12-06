"""Tests for the YubiCloud protocol adapter and Yubico OTP format helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
from typing import Any

import pytest

from custom_components.yubikey_totp_mfa.domain import (
    MfaVerifierUnavailableError,
    normalize_yubico_otp,
    yubico_public_id,
)
from custom_components.yubikey_totp_mfa.infrastructure.yubico_otp_verifier import (
    YubicoOtpVerifier,
)

_OTP = "c" * 44
_API_KEY = b"YubiCloud test signing key"
_API_KEY_B64 = base64.b64encode(_API_KEY).decode("ascii")


def _sign(values: dict[str, str]) -> str:
    payload = "&".join(f"{key}={value}" for key, value in sorted(values.items()))
    digest = hmac.new(_API_KEY, payload.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def _response(
    otp: str,
    nonce: str,
    status: str = "OK",
    *,
    alter_signature: bool = False,
) -> str:
    values = {"nonce": nonce, "otp": otp, "status": status, "sl": "25"}
    signature = _sign(values)
    values["h"] = f"{signature[:-1]}A" if alter_signature else signature
    return "\r\n".join(f"{key}={value}" for key, value in values.items())


class FakeResponse:
    def __init__(self, body: str, status: int = 200) -> None:
        self.body = body
        self.status = status
        self.released = False

    async def text(self) -> str:
        return self.body

    def release(self) -> None:
        self.released = True


class FakeSession:
    def __init__(self, body_factory: Any) -> None:
        self.body_factory = body_factory
        self.url: str | None = None
        self.params: dict[str, str] | None = None
        self.response: FakeResponse | None = None

    async def get(self, url: str, *, params: dict[str, str]) -> FakeResponse:
        self.url = url
        self.params = dict(params)
        body = self.body_factory(self.params)
        if isinstance(body, Exception):
            raise body
        self.response = body if isinstance(body, FakeResponse) else FakeResponse(body)
        return self.response


def test_yubico_otp_format_normalizes_modhex_and_extracts_public_id() -> None:
    assert normalize_yubico_otp("  " + "C" * 12 + "\n" + "C" * 32) == _OTP
    assert yubico_public_id(_OTP) == "c" * 12
    assert normalize_yubico_otp("x" * 44) is None
    assert normalize_yubico_otp("c" * 43) is None
    assert yubico_public_id("invalid") is None


@pytest.mark.asyncio
async def test_yubicloud_request_and_signed_response_are_verified() -> None:
    session = FakeSession(lambda params: _response(params["otp"], params["nonce"]))
    verifier = YubicoOtpVerifier(session, client_id="12345", api_key=_API_KEY_B64)

    assert await verifier.async_verify(_OTP, expected_public_id="c" * 12) is True

    assert session.url == "https://api.yubico.com/wsapi/2.0/verify"
    assert session.params is not None
    assert session.params["id"] == "12345"
    assert session.params["otp"] == _OTP
    assert len(session.params["nonce"]) == 40
    request_values = {key: value for key, value in session.params.items() if key != "h"}
    assert hmac.compare_digest(session.params["h"], _sign(request_values))
    assert session.response is not None and session.response.released is True


@pytest.mark.asyncio
async def test_yubicloud_rejects_replayed_otp_status() -> None:
    session = FakeSession(
        lambda params: _response(params["otp"], params["nonce"], "REPLAYED_OTP")
    )
    verifier = YubicoOtpVerifier(session, client_id="12345", api_key=_API_KEY_B64)

    assert await verifier.async_verify(_OTP) is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status",
    [
        "BAD_SIGNATURE",
        "NO_SUCH_CLIENT",
        "OPERATION_NOT_ALLOWED",
        "BACKEND_ERROR",
        "NOT_ENOUGH_ANSWERS",
    ],
)
async def test_yubicloud_operational_errors_are_not_counted_as_bad_otps(
    status: str,
) -> None:
    session = FakeSession(
        lambda params: _response(params["otp"], params["nonce"], status)
    )
    verifier = YubicoOtpVerifier(session, client_id="12345", api_key=_API_KEY_B64)

    with pytest.raises(MfaVerifierUnavailableError):
        await verifier.async_verify(_OTP)


@pytest.mark.asyncio
async def test_yubicloud_rejects_invalid_signatures_and_mismatched_response() -> None:
    verifier = YubicoOtpVerifier(
        FakeSession(
            lambda params: _response(
                params["otp"], params["nonce"], alter_signature=True
            )
        ),
        client_id="12345",
        api_key=_API_KEY_B64,
    )
    with pytest.raises(MfaVerifierUnavailableError):
        await verifier.async_verify(_OTP)

    verifier = YubicoOtpVerifier(
        FakeSession(lambda params: _response(params["otp"], "wrong-nonce")),
        client_id="12345",
        api_key=_API_KEY_B64,
    )
    with pytest.raises(MfaVerifierUnavailableError):
        await verifier.async_verify(_OTP)


@pytest.mark.asyncio
async def test_yubicloud_fails_closed_on_transport_error_and_wrong_key_id() -> None:
    session = FakeSession(lambda _: OSError("network unavailable"))
    verifier = YubicoOtpVerifier(session, client_id="12345", api_key=_API_KEY_B64)

    with pytest.raises(MfaVerifierUnavailableError):
        await verifier.async_verify(_OTP)

    submitted_params = dict(session.params or {})
    assert await verifier.async_verify(_OTP, expected_public_id="u" * 12) is False
    assert session.params == submitted_params


def test_yubicloud_credentials_must_be_valid() -> None:
    with pytest.raises(ValueError):
        YubicoOtpVerifier(
            FakeSession(lambda _: ""), client_id="0", api_key=_API_KEY_B64
        )
    with pytest.raises(ValueError):
        YubicoOtpVerifier(
            FakeSession(lambda _: ""), client_id="1", api_key="not-base64!"
        )
