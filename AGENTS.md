# AGENTS.md — Architectural & Engineering Specification

This document defines the mandatory 4-layer architecture, Home Assistant Core compatibility guidelines, security invariants, and coding rules for `hass-yubikey_totp_mfa_auth-integration` maintained by **Sebastian Schmidt (`seb5594`)**.

---

## 1. Strict 4-Layer Dependency Rule

Dependencies must point **inward only**:

1. **Layer 1 — Domain (`custom_components/yubikey_totp_mfa/domain/`)**
   - Pure Python standard library only (`hmac`, `hashlib`, `base64`, `secrets`, `struct`, `dataclasses`, `time`).
   - **FORBIDDEN:** Importing `homeassistant`, `aiohttp`, `voluptuous`, or any third-party package.
   - Contains RFC 6238 TOTP engine, constant-time verification, Base32 secret utilities, QR matrix/SVG generator, and domain models (`TotpCredential`, `PendingEnrollment`, `MfaDomainError`).
2. **Layer 2 — Application (`custom_components/yubikey_totp_mfa/application/`)**
   - Depends only on Layer 1 (`domain`) and Python stdlib.
   - Implements `TotpMfaService`: enrollment lifecycle, single-use TOTP time-step replay prevention (`last_verified_step`), and per-user rate limiting.
3. **Layer 3 — Infrastructure (`custom_components/yubikey_totp_mfa/infrastructure/`)**
   - Implements `TotpCredentialRepository` backed by `homeassistant.helpers.storage.Store`.
4. **Layer 4 — Presentation & HA Core (`custom_components/yubikey_totp_mfa/`)**
   - `mfa_module.py`: `YubiKeyTotpMfaModule(MultiFactorAuthModule)` & `YubiKeyTotpSetupFlow(SetupFlow)`.
   - `__init__.py`: Dynamic registration of `YubiKeyTotpMfaModule` into `hass.auth._mfa_modules` so users configure everything via UI (`ConfigFlow`) without touching `configuration.yaml`.
   - `config_flow.py`: `ConfigFlow` & `OptionsFlow`.
   - `services.py`: Service actions (`list_tokens`, `revoke_token`, `reset_lockout`).

---

## 2. Broad Home Assistant Core Compatibility Rules

- **Zero Native C-Extensions in `manifest.json`:** Do not require `pillow`, `pynacl`, or `cryptography` builds that can fail on older or custom Python environments; TOTP and QR SVG rendering are 100% pure Python stdlib.
- **Compatible `ConfigFlow` & `OptionsFlow`:** Support both HA `<2024.12` (explicit `self.config_entry = config_entry` in `OptionsFlow.__init__`) and HA `>=2024.12` (`self.config_entry` property).
- **Explicit `step_id`:** Always pass `step_id=...` in `async_show_form(...)` for full HA `2026.10+` / `2027.5` forward compatibility.
- **Safe MFA Module Lifecycle:** Register `YubiKeyTotpMfaModule` cleanly during `async_setup_entry` and remove it on `async_unload_entry` without disturbing other active MFA modules (such as built-in `totp` or `notify`).

---

## 3. Cryptographic & Security Invariants

- Secrets must be generated using `secrets.token_bytes(20)` (160-bit entropy, RFC 4226 Section 4 recommended minimum) and encoded in uppercase Base32 without padding issues.
- Code comparison **must** use `hmac.compare_digest` to eliminate timing side-channels.
- Replay protection: Each verified TOTP `time_step` must be persisted (`last_verified_step`), rejecting any code from `step <= last_verified_step`.
- Rate limiting: Consecutive failed verification attempts trigger an exponential/bounded cooldown per user.
