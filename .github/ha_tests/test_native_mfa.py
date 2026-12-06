"""Exercise the MFA module through Home Assistant Core's auth manager."""

from __future__ import annotations

import time

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.yubikey_totp_mfa.const import DOMAIN, MFA_MODULE_ID
from custom_components.yubikey_totp_mfa import _service_response_mode
from custom_components.yubikey_totp_mfa.domain import generate_totp_code


async def _setup_integration(hass) -> MockConfigEntry:
    """Set up auth and the YubiKey integration in a real Core test instance."""
    from homeassistant.setup import async_setup_component

    for component in ("http", "auth"):
        components = hass.config.components
        for attr in ("_all_components", "_top_level_components"):
            tracked = getattr(components, attr, None)
            if isinstance(tracked, set):
                set.discard(tracked, component)
        if isinstance(components, set):
            set.discard(components, component)
        else:
            components.discard(component)
        assert await async_setup_component(hass, component, {})

    entry = MockConfigEntry(
        domain=DOMAIN,
        title="YubiKey TOTP MFA",
        data={},
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    return entry


@pytest.mark.asyncio
async def test_mfa_is_registered_enrolled_verified_and_removed(hass) -> None:
    entry = await _setup_integration(hass)
    module = hass.auth.get_auth_mfa_module(MFA_MODULE_ID)
    assert module is not None
    assert module in hass.auth.auth_mfa_modules
    from homeassistant import core as ha_core

    assert hass.services.has_service(DOMAIN, "list_tokens") is (
        _service_response_mode(ha_core) is not None
    )

    user = await hass.auth.async_create_user("YubiKey MFA test user")
    flow = await module.async_setup_flow(user.id)
    first_step = await flow.async_step_init()
    assert first_step["type"] == "form"
    assert first_step["description_placeholders"]["qr_code"].startswith("<svg")

    pending = flow._enrollment
    assert pending is not None
    code, _ = generate_totp_code(
        pending.secret_b32,
        timestamp=time.time(),
        period=pending.period,
        digits=pending.digits,
        algorithm=pending.algorithm,
    )
    result = await flow.async_step_init({"label": "Primary YubiKey", "code": code})
    assert result["type"] == "create_entry"
    assert await module.async_is_user_setup(user.id)
    assert await hass.auth.async_get_enabled_mfa(user) == {
        MFA_MODULE_ID: module.name
    }

    assert await module.async_validate(user.id, {"code": code}) is False
    await hass.auth.async_disable_user_mfa(user, MFA_MODULE_ID)
    assert not await module.async_is_user_setup(user.id)

    assert await hass.config_entries.async_unload(entry.entry_id)
    assert hass.auth.get_auth_mfa_module(MFA_MODULE_ID) is None
    assert not hass.services.has_service(DOMAIN, "list_tokens")
