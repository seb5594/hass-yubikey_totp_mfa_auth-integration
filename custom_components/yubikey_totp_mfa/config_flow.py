"""Layer 4: ConfigFlow and OptionsFlow with broad HA Core version compatibility."""

from __future__ import annotations

import base64
import binascii
from typing import Any

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.core import callback
try:
    from homeassistant.data_entry_flow import FlowResult
except ImportError:
    FlowResult = dict[str, Any]

from .const import (
    CONF_ALGORITHM,
    CONF_ALLOW_MULTIPLE_TOKENS,
    CONF_DIGITS,
    CONF_ISSUER,
    CONF_LOCKOUT_SECONDS,
    CONF_MAX_ATTEMPTS,
    CONF_PERIOD,
    CONF_SKEW_WINDOWS,
    CONF_YUBICO_API_KEY,
    CONF_YUBICO_CLIENT_ID,
    CONF_YUBICO_OTP_ENABLED,
    DEFAULT_ALGORITHM,
    DEFAULT_ALLOW_MULTIPLE_TOKENS,
    DEFAULT_DIGITS,
    DEFAULT_ISSUER,
    DEFAULT_LOCKOUT_SECONDS,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_PERIOD,
    DEFAULT_SKEW_WINDOWS,
    DEFAULT_YUBICO_OTP_ENABLED,
    DOMAIN,
)


def _api_key_schema() -> Any:
    """Use a masked input where this Home Assistant release provides one."""
    try:
        from homeassistant.helpers.selector import TextSelector

        return TextSelector({"type": "password"})
    except (ImportError, AttributeError, TypeError, vol.Invalid):
        # Older Core versions expose no password selector; the integration still works there.
        return str


def _build_schema(
    defaults: dict[str, Any], *, include_yubico: bool = True
) -> vol.Schema:
    fields: dict[Any, Any] = {
        vol.Required(
            CONF_ISSUER, default=defaults.get(CONF_ISSUER, DEFAULT_ISSUER)
        ): str,
        vol.Required(
            CONF_DIGITS, default=defaults.get(CONF_DIGITS, DEFAULT_DIGITS)
        ): vol.In([6, 8]),
        vol.Required(
            CONF_PERIOD, default=defaults.get(CONF_PERIOD, DEFAULT_PERIOD)
        ): vol.In([15, 30, 60]),
        vol.Required(
            CONF_ALGORITHM, default=defaults.get(CONF_ALGORITHM, DEFAULT_ALGORITHM)
        ): vol.In(["SHA1", "SHA256", "SHA512"]),
        vol.Required(
            CONF_SKEW_WINDOWS,
            default=defaults.get(CONF_SKEW_WINDOWS, DEFAULT_SKEW_WINDOWS),
        ): vol.All(vol.Coerce(int), vol.Range(min=0, max=3)),
        vol.Optional(
            CONF_ALLOW_MULTIPLE_TOKENS,
            default=defaults.get(
                CONF_ALLOW_MULTIPLE_TOKENS, DEFAULT_ALLOW_MULTIPLE_TOKENS
            ),
        ): bool,
        vol.Optional(
            CONF_MAX_ATTEMPTS,
            default=defaults.get(CONF_MAX_ATTEMPTS, DEFAULT_MAX_ATTEMPTS),
        ): vol.All(vol.Coerce(int), vol.Range(min=3, max=20)),
        vol.Optional(
            CONF_LOCKOUT_SECONDS,
            default=defaults.get(CONF_LOCKOUT_SECONDS, DEFAULT_LOCKOUT_SECONDS),
        ): vol.All(vol.Coerce(int), vol.Range(min=30, max=3600)),
    }
    if include_yubico:
        fields.update(
            {
                vol.Optional(
                    CONF_YUBICO_OTP_ENABLED,
                    default=defaults.get(
                        CONF_YUBICO_OTP_ENABLED, DEFAULT_YUBICO_OTP_ENABLED
                    ),
                ): bool,
                vol.Optional(
                    CONF_YUBICO_CLIENT_ID,
                    default=defaults.get(CONF_YUBICO_CLIENT_ID, ""),
                ): str,
                vol.Optional(CONF_YUBICO_API_KEY): _api_key_schema(),
            }
        )
    return vol.Schema(fields)


def _validate(
    user_input: dict[str, Any],
    existing_api_key: str | None = None,
) -> dict[str, str]:
    errors: dict[str, str] = {}
    issuer = str(user_input.get(CONF_ISSUER, "")).strip()
    if not issuer or ":" in issuer:
        errors[CONF_ISSUER] = "invalid_issuer"
    if user_input.get(CONF_YUBICO_OTP_ENABLED):
        client_id = str(user_input.get(CONF_YUBICO_CLIENT_ID, "")).strip()
        api_key = "".join(
            str(user_input.get(CONF_YUBICO_API_KEY) or existing_api_key or "").split()
        )
        if (
            not client_id.isascii()
            or not client_id.isdigit()
            or not client_id.strip("0")
        ):
            errors[CONF_YUBICO_CLIENT_ID] = "invalid_yubico_client_id"
        try:
            decoded_key = base64.b64decode(api_key, validate=True)
        except (binascii.Error, ValueError):
            decoded_key = b""
        if not decoded_key:
            errors[CONF_YUBICO_API_KEY] = "invalid_yubico_api_key"
    return errors


def _clean_config(
    defaults: dict[str, Any], user_input: dict[str, Any]
) -> dict[str, Any]:
    """Merge edits without pre-filling the stored API secret in the options form."""
    cleaned = {**defaults, **user_input}
    cleaned[CONF_ISSUER] = str(cleaned.get(CONF_ISSUER, DEFAULT_ISSUER)).strip()
    cleaned[CONF_YUBICO_OTP_ENABLED] = bool(
        cleaned.get(CONF_YUBICO_OTP_ENABLED, DEFAULT_YUBICO_OTP_ENABLED)
    )
    if cleaned[CONF_YUBICO_OTP_ENABLED]:
        cleaned[CONF_YUBICO_CLIENT_ID] = str(
            cleaned.get(CONF_YUBICO_CLIENT_ID, "")
        ).strip()
        api_key = user_input.get(CONF_YUBICO_API_KEY) or defaults.get(
            CONF_YUBICO_API_KEY
        )
        cleaned[CONF_YUBICO_API_KEY] = "".join(str(api_key or "").split())
    else:
        cleaned.pop(CONF_YUBICO_CLIENT_ID, None)
        cleaned.pop(CONF_YUBICO_API_KEY, None)
    return cleaned


class YubiKeyTotpMfaConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """ConfigFlow for YubiKey TOTP MFA Authentication."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")

        defaults: dict[str, Any] = {
            CONF_ISSUER: DEFAULT_ISSUER,
            CONF_DIGITS: DEFAULT_DIGITS,
            CONF_PERIOD: DEFAULT_PERIOD,
            CONF_ALGORITHM: DEFAULT_ALGORITHM,
            CONF_SKEW_WINDOWS: DEFAULT_SKEW_WINDOWS,
            CONF_ALLOW_MULTIPLE_TOKENS: DEFAULT_ALLOW_MULTIPLE_TOKENS,
            CONF_MAX_ATTEMPTS: DEFAULT_MAX_ATTEMPTS,
            CONF_LOCKOUT_SECONDS: DEFAULT_LOCKOUT_SECONDS,
        }
        errors: dict[str, str] = {}

        if user_input is not None:
            errors = _validate(user_input)
            if not errors:
                cleaned = _clean_config({}, user_input)
                return self.async_create_entry(
                    title=f"YubiKey MFA ({cleaned[CONF_ISSUER]})",
                    data=cleaned,
                )
            defaults.update(user_input)

        return self.async_show_form(
            step_id="user",
            data_schema=_build_schema(defaults, include_yubico=False),
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> YubiKeyTotpMfaOptionsFlow:
        return YubiKeyTotpMfaOptionsFlow(config_entry)


class YubiKeyTotpMfaOptionsFlow(config_entries.OptionsFlow):
    """OptionsFlow supporting both HA <2024.12 and HA >=2024.12."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        self._entry = config_entry

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        config_defaults = {**self._entry.data, **self._entry.options}
        defaults = {
            key: value
            for key, value in config_defaults.items()
            if key != CONF_YUBICO_API_KEY
        }
        errors: dict[str, str] = {}

        if user_input is not None:
            errors = _validate(
                user_input,
                existing_api_key=config_defaults.get(CONF_YUBICO_API_KEY),
            )
            if not errors:
                cleaned = _clean_config(config_defaults, user_input)
                return self.async_create_entry(title="", data=cleaned)
            defaults.update(user_input)

        return self.async_show_form(
            step_id="init",
            data_schema=_build_schema(defaults),
            errors=errors,
        )
