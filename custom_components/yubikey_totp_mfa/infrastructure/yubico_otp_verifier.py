"""YubiCloud client for validating touch-triggered 44-character Yubico OTPs."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import secrets
from typing import Any

from ..domain import MfaVerifierUnavailableError, normalize_yubico_otp

_YUBICLOUD_VERIFY_URL = "https://api.yubico.com/wsapi/2.0/verify"
_REQUEST_TIMEOUT_SECONDS = 5
_INVALID_OTP_STATUSES = {"BAD_OTP", "REPLAYED_OTP", "REPLAYED_REQUEST"}


def _signature(values: dict[str, str], key: bytes) -> str:
    """Return the YubiCloud protocol HMAC-SHA1 signature for sorted parameters."""
    message = "&".join(f"{name}={value}" for name, value in sorted(values.items()))
    digest = hmac.new(key, message.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def _parse_response(body: str) -> dict[str, str] | None:
    """Parse YubiCloud's newline-separated response and reject duplicate keys."""
    values: dict[str, str] = {}
    for line in body.splitlines():
        if not line:
            continue
        name, separator, value = line.partition("=")
        if not separator or not name or name in values:
            return None
        values[name] = value
    return values


class YubicoOtpVerifier:
    """Validate Yubico OTPs with signed YubiCloud requests and responses."""

    def __init__(
        self,
        session: Any,
        client_id: str,
        api_key: str,
        endpoint: str = _YUBICLOUD_VERIFY_URL,
    ) -> None:
        self._session = session
        self._client_id = client_id.strip()
        try:
            self._api_key = base64.b64decode("".join(api_key.split()), validate=True)
        except (binascii.Error, ValueError, TypeError) as err:
            raise ValueError("YubiCloud API key must be valid Base64.") from err
        if (
            not self._client_id.isascii()
            or not self._client_id.isdigit()
            or not self._client_id.strip("0")
            or not self._api_key
        ):
            raise ValueError("YubiCloud client ID and API key are required.")
        self._endpoint = endpoint

    async def async_verify(
        self,
        value: str,
        expected_public_id: str | None = None,
    ) -> bool:
        """Return whether the OTP is valid; raise when the verifier cannot be trusted."""
        otp = normalize_yubico_otp(value)
        if otp is None:
            return False
        if expected_public_id is not None and not hmac.compare_digest(
            otp[:12], expected_public_id.lower()
        ):
            return False

        params = {
            "id": self._client_id,
            "otp": otp,
            "nonce": secrets.token_hex(20),
        }
        params["h"] = _signature(params, self._api_key)

        async def request() -> tuple[int, str]:
            response = await self._session.get(self._endpoint, params=params)
            try:
                if response.status != 200:
                    raise MfaVerifierUnavailableError(
                        "YubiCloud returned an unsuccessful HTTP response."
                    )
                return response.status, await response.text()
            finally:
                release = getattr(response, "release", None)
                if release is not None:
                    release()

        try:
            _, body = await asyncio.wait_for(
                request(), timeout=_REQUEST_TIMEOUT_SECONDS
            )
        except MfaVerifierUnavailableError:
            raise
        except Exception as err:
            raise MfaVerifierUnavailableError(
                "YubiCloud could not be reached or returned an invalid response."
            ) from err

        response_values = _parse_response(body)
        if response_values is None:
            raise MfaVerifierUnavailableError(
                "YubiCloud returned a malformed response."
            )

        response_signature = response_values.pop("h", None)
        if response_signature is None or not hmac.compare_digest(
            response_signature, _signature(response_values, self._api_key)
        ):
            raise MfaVerifierUnavailableError(
                "YubiCloud response signature is invalid."
            )
        if response_values.get("nonce") != params["nonce"]:
            raise MfaVerifierUnavailableError(
                "YubiCloud response nonce does not match."
            )
        if response_values.get("otp") != otp:
            raise MfaVerifierUnavailableError("YubiCloud response OTP does not match.")
        status = response_values.get("status")
        if status == "OK":
            return True
        if status in _INVALID_OTP_STATUSES:
            return False
        raise MfaVerifierUnavailableError(
            f"YubiCloud could not validate the OTP (status: {status or 'missing'})."
        )
