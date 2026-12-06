"""Persistent Home Assistant .storage repository for YubiKey TOTP secrets."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from ..const import STORAGE_KEY, STORAGE_VERSION
from ..domain import TotpCredential


class TotpCredentialRepository:
    """Stores enrolled YubiKey OATH-TOTP credentials & replay step watermarks."""

    def __init__(self, hass: HomeAssistant) -> None:
        self._store: Store[dict[str, Any]] = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self._tokens: dict[str, TotpCredential] = {}

    async def async_load(self) -> None:
        raw = await self._store.async_load()
        self._tokens.clear()
        if not raw or "tokens" not in raw:
            return
        for item in raw["tokens"]:
            cred = TotpCredential.from_dict(item)
            self._tokens[cred.token_id] = cred

    async def async_save(self) -> None:
        payload = {"tokens": [t.to_dict() for t in self._tokens.values()]}
        await self._store.async_save(payload)

    def list_all(self) -> list[TotpCredential]:
        return list(self._tokens.values())

    def list_for_user(self, user_id: str) -> list[TotpCredential]:
        return [t for t in self._tokens.values() if t.user_id == user_id]

    async def async_add(self, credential: TotpCredential) -> None:
        self._tokens[credential.token_id] = credential
        await self.async_save()

    async def async_mark_verified(self, token_id: str, verified_step: int) -> None:
        token = self._tokens.get(token_id)
        if token is None:
            return
        token.last_verified_step = verified_step
        token.last_used_at = datetime.now(UTC).isoformat()
        await self.async_save()

    async def async_remove(self, token_id: str, user_id: str | None = None) -> bool:
        token = self._tokens.get(token_id)
        if token is None:
            return False
        if user_id is not None and token.user_id != user_id:
            return False
        del self._tokens[token_id]
        await self.async_save()
        return True
