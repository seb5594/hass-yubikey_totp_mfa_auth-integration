"""Layer 4: ConfigFlow and OptionsFlow with broad HA Core version compatibility."""

from __future__ import annotations

from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResult

from .const import (
    CONF_ALGORITHM,
    CONF_ALLOW_MULTIPLE_TOKENS,
    CONF_DIGITS,
    CONF_ISSUER,
    CONF_LOCKOUT_SECONDS,
    CONF_MAX_ATTEMPTS,
    CONF_PERIOD,
    CONF_SKEW_WINDOWS,
    DEFAULT_ALGORITHM,
    DEFAULT_ALLOW_MULTIPLE_TOKENS,
    DEFAULT_DIGITS,
    DEFAULT_ISSUER,
    DEFAULT_LOCKOUT_SECONDS,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_PERIOD,
    DEFAULT_SKEW_WINDOWS,
    DOMAIN,
)


def _build_schema(defaults: dict[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required(CONF_ISSUER, default=defaults.get(CONF_ISSUER, DEFAULT_ISSUER)): str,
            vol.Required(CONF_DIGITS, default=defaults.get(CONF_DIGITS, DEFAULT_DIGITS)): vol.In(
                [6, 8]
            ),
            vol.Required(CONF_PERIOD, default=defaults.get(CONF_PERIOD, DEFAULT_PERIOD)): vol.In(
                [15, 30, 60]
            ),
            vol.Required(
                CONF_ALGORITHM, default=defaults.get(CONF_ALGORITHM, DEFAULT_ALGORITHM)
            ): vol.In(["SHA1", "SHA256", "SHA512"]),
            vol.Required(
                CONF_SKEW_WINDOWS, default=defaults.get(CONF_SKEW_WINDOWS, DEFAULT_SKEW_WINDOWS)
            ): vol.All(vol.Coerce(int), vol.Range(min=0, max=3)),
            vol.Optional(
                CONF_ALLOW_MULTIPLE_TOKENS,
                default=defaults.get(CONF_ALLOW_MULTIPLE_TOKENS, DEFAULT_ALLOW_MULTIPLE_TOKENS),
            ): bool,
            vol.Optional(
                CONF_MAX_ATTEMPTS, default=defaults.get(CONF_MAX_ATTEMPTS, DEFAULT_MAX_ATTEMPTS)
            ): vol.All(vol.Coerce(int), vol.Range(min=3, max=20)),
            vol.Optional(
                CONF_LOCKOUT_SECONDS,
                default=defaults.get(CONF_LOCKOUT_SECONDS, DEFAULT_LOCKOUT_SECONDS),
            ): vol.All(vol.Coerce(int), vol.Range(min=30, max=3600)),
        }
    )


def _validate(user_input: dict[str, Any]) -> dict[str, str]:
    errors: dict[str, str] = {}
    issuer = str(user_input.get(CONF_ISSUER, "")).strip()
    if not issuer or ":" in issuer:
        errors[CONF_ISSUER] = "invalid_issuer"
    return errors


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
                cleaned = {**user_input, CONF_ISSUER: user_input[CONF_ISSUER].strip()}
                return self.async_create_entry(
                    title=f"YubiKey TOTP MFA ({cleaned[CONF_ISSUER]})",
                    data=cleaned,
                )
            defaults.update(user_input)

        return self.async_show_form(
            step_id="user",
            data_schema=_build_schema(defaults),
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
        defaults = {**self._entry.data, **self._entry.options}
        errors: dict[str, str] = {}

        if user_input is not None:
            errors = _validate(user_input)
            if not errors:
                cleaned = {**user_input, CONF_ISSUER: user_input[CONF_ISSUER].strip()}
                return self.async_create_entry(title="", data=cleaned)
            defaults.update(user_input)

        return self.async_show_form(
            step_id="init",
            data_schema=_build_schema(defaults),
            errors=errors,
        )
