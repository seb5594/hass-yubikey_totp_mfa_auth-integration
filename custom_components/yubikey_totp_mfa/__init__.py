"""Home Assistant integration entry point for YubiKey TOTP MFA."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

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
    DATA_MODULE,
    DATA_REPOSITORY,
    DATA_SERVICE,
    DEFAULT_ALGORITHM,
    DEFAULT_ALLOW_MULTIPLE_TOKENS,
    DEFAULT_DIGITS,
    DEFAULT_ISSUER,
    DEFAULT_LOCKOUT_SECONDS,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_PERIOD,
    DEFAULT_SKEW_WINDOWS,
    DOMAIN,
    MFA_MODULE_ID,
)

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import HomeAssistant

    from .application import TotpMfaService
    from .domain import TotpConfig
    from .mfa_module import YubiKeyTotpMfaModule

_LOGGER = logging.getLogger(__name__)


def _build_totp_config(cfg: dict[str, Any]) -> TotpConfig:
    """Build the domain policy from a config entry."""
    from .domain import TotpConfig

    return TotpConfig(
        issuer=str(cfg.get(CONF_ISSUER, DEFAULT_ISSUER)),
        digits=int(cfg.get(CONF_DIGITS, DEFAULT_DIGITS)),
        period=int(cfg.get(CONF_PERIOD, DEFAULT_PERIOD)),
        algorithm=str(cfg.get(CONF_ALGORITHM, DEFAULT_ALGORITHM)),
        skew_windows=int(cfg.get(CONF_SKEW_WINDOWS, DEFAULT_SKEW_WINDOWS)),
        allow_multiple_tokens=bool(
            cfg.get(CONF_ALLOW_MULTIPLE_TOKENS, DEFAULT_ALLOW_MULTIPLE_TOKENS)
        ),
        max_attempts=int(cfg.get(CONF_MAX_ATTEMPTS, DEFAULT_MAX_ATTEMPTS)),
        lockout_seconds=int(cfg.get(CONF_LOCKOUT_SECONDS, DEFAULT_LOCKOUT_SECONDS)),
    )


def _register_mfa_module(
    hass: HomeAssistant, service: TotpMfaService
) -> YubiKeyTotpMfaModule:
    """Register the module in Home Assistant's active MFA module collection.

    Home Assistant does not expose a public runtime registration method for MFA modules.
    This guarded adapter keeps the integration usable from a config entry and fails clearly
    if Core changes the internal collection it currently exposes.
    """
    from .mfa_module import YubiKeyTotpMfaModule

    mfa_modules = getattr(hass.auth, "_mfa_modules", None)
    if not isinstance(mfa_modules, dict):
        raise RuntimeError(
            "Home Assistant does not expose its active MFA module collection"
        )

    existing = mfa_modules.get(MFA_MODULE_ID)
    if existing is not None:
        if isinstance(existing, YubiKeyTotpMfaModule):
            existing.service = service
            return existing
        raise RuntimeError(f"MFA module ID {MFA_MODULE_ID!r} is already in use")

    module = YubiKeyTotpMfaModule(
        hass=hass,
        config={"type": MFA_MODULE_ID},
        service=service,
    )
    mfa_modules[MFA_MODULE_ID] = module
    _LOGGER.info("Registered native Home Assistant MFA module '%s'", MFA_MODULE_ID)
    return module


def _unregister_mfa_module(
    hass: HomeAssistant, module: YubiKeyTotpMfaModule | None
) -> None:
    """Remove only the module instance installed by this config entry."""
    if module is None:
        return
    mfa_modules = getattr(hass.auth, "_mfa_modules", None)
    if isinstance(mfa_modules, dict) and mfa_modules.get(MFA_MODULE_ID) is module:
        mfa_modules.pop(MFA_MODULE_ID, None)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up YubiKey TOTP MFA from a config entry."""
    import voluptuous as vol
    from homeassistant import core as ha_core
    from homeassistant.helpers import config_validation as cv

    from .application import TotpMfaService
    from .infrastructure import TotpCredentialRepository

    domain_data = hass.data.setdefault(DOMAIN, {})
    cfg = {**entry.data, **entry.options}
    totp_config = _build_totp_config(cfg)

    repository: TotpCredentialRepository = domain_data.get(
        DATA_REPOSITORY
    ) or TotpCredentialRepository(hass)
    await repository.async_load()

    yubico_verifier = None
    if cfg.get(CONF_YUBICO_OTP_ENABLED):
        client_id = str(cfg.get(CONF_YUBICO_CLIENT_ID, "")).strip()
        api_key = str(cfg.get(CONF_YUBICO_API_KEY, "")).strip()
        if client_id and api_key:
            from homeassistant.helpers.aiohttp_client import async_get_clientsession

            from .infrastructure import YubicoOtpVerifier

            try:
                yubico_verifier = YubicoOtpVerifier(
                    session=async_get_clientsession(hass),
                    client_id=client_id,
                    api_key=api_key,
                )
            except ValueError:
                _LOGGER.error(
                    "YubiCloud OTP validation is enabled with invalid credentials"
                )
        else:
            _LOGGER.error("YubiCloud OTP validation is enabled without API credentials")

    service = TotpMfaService(
        repository=repository,
        config=totp_config,
        yubico_verifier=yubico_verifier,
    )
    module = _register_mfa_module(hass, service)

    domain_data[DATA_REPOSITORY] = repository
    domain_data[DATA_SERVICE] = service
    domain_data[DATA_MODULE] = module

    async def handle_list_tokens(call: Any) -> dict[str, Any]:
        user_id = call.data.get("user_id")
        tokens = (
            service.list_user_tokens(user_id) if user_id else service.list_all_tokens()
        )
        return {"tokens": [token.to_public_dict() for token in tokens]}

    async def handle_revoke_token(call: Any) -> None:
        await service.revoke_token(token_id=call.data["token_id"])

    async def handle_reset_lockout(call: Any) -> None:
        service.reset_lockout(user_id=call.data["user_id"])

    response_mode = _service_response_mode(ha_core)
    if response_mode is not None and not hass.services.has_service(
        DOMAIN, "list_tokens"
    ):
        hass.services.async_register(
            DOMAIN,
            "list_tokens",
            handle_list_tokens,
            schema=vol.Schema({vol.Optional("user_id"): cv.string}),
            supports_response=response_mode,
        )

    if not hass.services.has_service(DOMAIN, "revoke_token"):
        hass.services.async_register(
            DOMAIN,
            "revoke_token",
            handle_revoke_token,
            schema=vol.Schema({vol.Required("token_id"): cv.string}),
        )

    if not hass.services.has_service(DOMAIN, "reset_lockout"):
        hass.services.async_register(
            DOMAIN,
            "reset_lockout",
            handle_reset_lockout,
            schema=vol.Schema({vol.Required("user_id"): cv.string}),
        )

    entry.async_on_unload(entry.add_update_listener(_async_reload_entry))
    return True


def _service_response_mode(core_module: Any) -> Any | None:
    """Return Core's response-only mode when this release supports service results."""
    return getattr(getattr(core_module, "SupportsResponse", None), "ONLY", None)


async def _async_reload_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload after option changes."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload the module and its services cleanly."""
    domain_data = hass.data.get(DOMAIN, {})
    _unregister_mfa_module(hass, domain_data.get(DATA_MODULE))
    hass.services.async_remove(DOMAIN, "list_tokens")
    hass.services.async_remove(DOMAIN, "revoke_token")
    hass.services.async_remove(DOMAIN, "reset_lockout")
    domain_data.pop(DATA_MODULE, None)
    domain_data.pop(DATA_SERVICE, None)
    return True


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Delete saved TOTP secrets when the user removes the integration."""
    from .infrastructure import TotpCredentialRepository

    domain_data = hass.data.get(DOMAIN, {})
    repository = domain_data.pop(DATA_REPOSITORY, None)
    if repository is None:
        repository = TotpCredentialRepository(hass)
    await repository.async_clear()
    hass.data.pop(DOMAIN, None)
