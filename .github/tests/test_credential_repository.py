"""Persistence tests for the Home Assistant storage adapter."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest

from custom_components.yubikey_totp_mfa.domain import TotpCredential
from custom_components.yubikey_totp_mfa.infrastructure.credential_repository import (
    TotpCredentialRepository,
    _store_constructor_options,
)


class MemoryStore:
    """Store test double that keeps Home Assistant out of the regular unit suite."""

    def __init__(self) -> None:
        self.data: dict[str, Any] | None = None

    async def async_load(self) -> dict[str, Any] | None:
        return deepcopy(self.data)

    async def async_save(self, data: dict[str, Any]) -> None:
        self.data = deepcopy(data)

    async def async_remove(self) -> None:
        self.data = None


def test_store_options_follow_the_home_assistant_api() -> None:
    class OlderStore:
        def __init__(self, hass, version, key, *, private=False):
            pass

    class CurrentStore:
        def __init__(self, hass, version, key, *, private=False, atomic_writes=False):
            pass

    assert _store_constructor_options(OlderStore) == {"private": True}
    assert _store_constructor_options(CurrentStore) == {
        "private": True,
        "atomic_writes": True,
    }


@pytest.mark.asyncio
async def test_repository_round_trips_credentials_and_replay_watermarks() -> None:
    store = MemoryStore()
    repository = TotpCredentialRepository(hass=None, store=store)
    await repository.async_load()

    credential = TotpCredential(
        token_id="token-1",
        user_id="user-1",
        label="YubiKey 5 NFC",
        secret_b32="JBSWY3DPEHPK3PXP",
    )
    await repository.async_add(credential)
    await repository.async_mark_verified("token-1", 56_666_667)

    reloaded = TotpCredentialRepository(hass=None, store=store)
    await reloaded.async_load()
    restored = reloaded.list_for_user("user-1")[0]
    assert restored.secret_b32 == credential.secret_b32
    assert restored.last_verified_step == 56_666_667
    assert restored.last_used_at is not None

    assert await reloaded.async_remove("token-1", user_id="someone-else") is False
    assert await reloaded.async_remove("token-1", user_id="user-1") is True
    assert reloaded.list_all() == []


@pytest.mark.asyncio
async def test_repository_ignores_an_empty_store() -> None:
    repository = TotpCredentialRepository(hass=None, store=MemoryStore())
    await repository.async_load()
    assert repository.list_all() == []


@pytest.mark.asyncio
async def test_repository_clear_removes_persisted_secrets() -> None:
    store = MemoryStore()
    repository = TotpCredentialRepository(hass=None, store=store)
    await repository.async_add(
        TotpCredential(
            token_id="token-1",
            user_id="user-1",
            label="YubiKey",
            secret_b32="JBSWY3DPEHPK3PXP",
        )
    )

    await repository.async_clear()
    assert store.data is None
    assert repository.list_all() == []


@pytest.mark.asyncio
async def test_repository_reads_legacy_totp_entries_without_a_type_field() -> None:
    store = MemoryStore()
    store.data = {
        "tokens": [
            {
                "token_id": "legacy",
                "user_id": "user-1",
                "label": "Older key",
                "secret_b32": "JBSWY3DPEHPK3PXP",
            }
        ]
    }
    repository = TotpCredentialRepository(hass=None, store=store)
    await repository.async_load()

    credential = repository.list_for_user("user-1")[0]
    assert credential.credential_type == "totp"
    assert credential.secret_b32 == "JBSWY3DPEHPK3PXP"


@pytest.mark.asyncio
async def test_repository_round_trips_yubico_otp_without_a_shared_secret() -> None:
    store = MemoryStore()
    repository = TotpCredentialRepository(hass=None, store=store)
    credential = TotpCredential(
        token_id="yubico-1",
        user_id="user-1",
        label="Older YubiKey",
        secret_b32=None,
        credential_type="yubico_otp",
        public_id="cccccccccccc",
    )
    await repository.async_add(credential)

    reloaded = TotpCredentialRepository(hass=None, store=store)
    await reloaded.async_load()
    restored = reloaded.list_for_user("user-1")[0]
    assert restored.credential_type == "yubico_otp"
    assert restored.secret_b32 is None
    assert restored.public_id == "cccccccccccc"
    assert store.data is not None
    assert store.data["tokens"][0]["secret_b32"] is None
