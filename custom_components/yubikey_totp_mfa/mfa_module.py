"""Layer 4: Native Home Assistant MFA module for YubiKey OTP."""

from __future__ import annotations

import base64
import logging
from typing import Any

try:
    import probatio as schema
except ImportError:  # Home Assistant before the probatio migration
    import voluptuous as schema

from homeassistant.auth.mfa_modules import (
    MULTI_FACTOR_AUTH_MODULES,
    MultiFactorAuthModule,
    SetupFlow,
)
from homeassistant.core import HomeAssistant
try:
    from homeassistant.data_entry_flow import FlowResult
except ImportError:
    FlowResult = dict[str, Any]

from .application import TotpMfaService
from .const import MFA_MODULE_ID, MFA_MODULE_NAME
from .domain import (
    MfaCredentialAlreadyEnrolledError,
    MfaDomainError,
    MfaLockoutError,
    MfaVerifierUnavailableError,
    PendingEnrollment,
)

_LOGGER = logging.getLogger(__name__)


@MULTI_FACTOR_AUTH_MODULES.register(MFA_MODULE_ID)
class YubiKeyTotpMfaModule(MultiFactorAuthModule):
    """Native Home Assistant MFA module for OATH-TOTP and Yubico OTP."""

    DEFAULT_TITLE = MFA_MODULE_NAME
    MAX_RETRY_TIME = 5

    def __init__(
        self,
        hass: HomeAssistant,
        config: dict[str, Any],
        service: TotpMfaService | None = None,
    ) -> None:
        super().__init__(hass, config)
        self.service = service

    @property
    def input_schema(self) -> Any:
        """Schema displayed on Home Assistant's login MFA challenge screen."""
        return schema.Schema({schema.Required("code"): str})

    async def async_setup_flow(self, user_id: str) -> SetupFlow:
        """Return the profile flow for enrolling a TOTP or Yubico OTP credential."""
        return YubiKeyTotpSetupFlow(self, self.input_schema, user_id)

    async def async_setup_user(self, user_id: str, setup_data: Any) -> Any:
        """Finalize enrollment after its first valid code has been confirmed."""
        return setup_data

    async def async_depose_user(self, user_id: str) -> None:
        """Remove all enrolled YubiKey credentials when the user disables this module."""
        if self.service is None:
            return
        for token in list(self.service.list_user_tokens(user_id)):
            await self.service.revoke_token(token.token_id, user_id=user_id)

    async def async_is_user_setup(self, user_id: str) -> bool:
        """Return True if the user has at least one enrolled YubiKey credential."""
        if self.service is None:
            return False
        return self.service.has_enrolled_tokens(user_id)

    async def async_validate(self, user_id: str, user_input: dict[str, Any]) -> bool:
        """Validate OATH-TOTP or a 44-character Yubico OTP during Home Assistant login."""
        if self.service is None:
            _LOGGER.error("YubiKey MFA service is not initialized")
            return False

        code = str(user_input.get("code", "")).strip()
        try:
            return await self.service.verify_user_code(user_id=user_id, code=code)
        except MfaLockoutError as err:
            _LOGGER.warning("MFA lockout active for user %s: %s", user_id, err)
            return False
        except MfaVerifierUnavailableError:
            _LOGGER.warning(
                "YubiCloud is unavailable while validating YubiKey OTP for user %s",
                user_id,
            )
            return False
        except MfaDomainError as err:
            _LOGGER.warning(
                "Could not validate YubiKey OTP for user %s: %s", user_id, err
            )
            return False


class YubiKeyTotpSetupFlow(SetupFlow):
    """Interactive enrollment flow for OATH-TOTP and touch-triggered Yubico OTP."""

    def __init__(
        self,
        auth_module: YubiKeyTotpMfaModule,
        setup_schema: Any,
        user_id: str,
    ) -> None:
        super().__init__(auth_module, setup_schema, user_id)
        self._module = auth_module
        self._enrollment: PendingEnrollment | None = None

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Show both enrollment routes and accept the selected YubiKey OTP format."""
        if self._module.service is None:
            return self.async_abort(reason="service_not_ready")

        errors: dict[str, str] = {}

        if self._enrollment is None:
            user = await self._module.hass.auth.async_get_user(self._user_id)
            username = user.name if user and user.name else self._user_id
            try:
                self._enrollment = self._module.service.begin_enrollment(
                    user_id=self._user_id,
                    username=username,
                )
            except MfaDomainError:
                return self.async_abort(reason="max_tokens_reached")

        if user_input is not None:
            code = str(user_input.get("code", "")).strip()
            label = str(user_input.get("label", "YubiKey")).strip()
            try:
                credential = await self._module.service.complete_enrollment(
                    enrollment_id=self._enrollment.enrollment_id,
                    user_id=self._user_id,
                    code=code,
                    label=label,
                )
                return self.async_create_entry(
                    title=credential.label,
                    data={"token_id": credential.token_id},
                )
            except MfaCredentialAlreadyEnrolledError:
                errors["base"] = "key_already_enrolled"
            except MfaVerifierUnavailableError:
                errors["base"] = "verification_service_unavailable"
            except MfaDomainError:
                errors["base"] = "invalid_code"

        assert self._enrollment is not None
        return self.async_show_form(
            step_id="init",
            data_schema=schema.Schema(
                {
                    schema.Optional("label", default="YubiKey"): str,
                    schema.Required("code"): str,
                }
            ),
            errors=errors,
            description_placeholders={
                "qr_code": base64.b64decode(
                    self._enrollment.qr_svg_data_uri.partition(",")[2]
                ).decode("utf-8"),
                "code": self._enrollment.secret_b32,
                "otpauth_uri": self._enrollment.otpauth_uri,
                "yubico_authenticator_url": "https://www.yubico.com/products/yubico-authenticator/",
                "yubico_api_key_url": "https://upgrade.yubico.com/getapikey/",
            },
        )
